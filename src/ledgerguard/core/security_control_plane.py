"""Enterprise AI Security Kit runtime control plane wired into LedgerGuard.

Bridges LedgerGuard's EdDSA session claims, FastMCP PolicyGateway, and ReconciliationEngine onto
the Enterprise AI Security Kit's fail-closed YAML policies, ModelGateway allowlist, SecureRag,
ExecutionSandbox, kill switch, and SHA-256 hash-chained AuditLog.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from enterprise_ai_security.amounts import require_amount_cents
from enterprise_ai_security.audit import AuditLog
from enterprise_ai_security.circuit_breaker import CircuitBreaker as KitCircuitBreaker
from enterprise_ai_security.control_plane import ControlPlane
from enterprise_ai_security.delegation import DelegationPolicy, load_delegation_policy
from enterprise_ai_security.exceptions import (
    AmountExceedsLimitError as KitAmountError,
)
from enterprise_ai_security.exceptions import (
    GuardrailError,
    KillSwitchError,
    ModelDeniedError,
    PolicyDeniedError,
    SecurityError,
    TenantIsolationError,
)
from enterprise_ai_security.exceptions import (
    ScopeViolationError as KitScopeError,
)
from enterprise_ai_security.guardrails import inspect_output, redact_secrets, wrap_untrusted
from enterprise_ai_security.identity import TokenIssuer as KitTokenIssuer
from enterprise_ai_security.models import SessionClaims as KitSessionClaims
from enterprise_ai_security.models import ToolCall
from enterprise_ai_security.policy import PolicyEngine
from enterprise_ai_security.rag import Document, SecureRag
from enterprise_ai_security.sandbox import ExecutionSandbox
from ledgerguard.config import Settings, get_settings
from ledgerguard.core.policy_registry import find_repo_root
from ledgerguard.core.sessions import SessionClaims
from ledgerguard.domain.exceptions import AmountExceedsLimitError, PolicyError, ScopeViolationError


def resolve_tool_policy_path(settings: Settings | None = None) -> Path:
    cfg = settings or get_settings()
    candidate = find_repo_root() / cfg.policies_dir / cfg.tool_allowlist_policy
    if candidate.is_file():
        return candidate
    fallback = Path.cwd() / cfg.policies_dir / cfg.tool_allowlist_policy
    if fallback.is_file():
        return fallback
    raise PolicyError(f"required tool allowlist policy not found: {cfg.tool_allowlist_policy}", status=500)


def _kit_signing_secret(settings: Settings) -> str:
    # ControlPlane's internal TokenIssuer requires >= 32 characters; derive a deterministic
    # 64-hex-char internal secret when the local dev key is shorter.
    material = settings.local_jwt_signing_key or "ledgerguard-internal-control-plane-key"
    return hashlib.sha256(f"ledgerguard-kit-cp:{material}".encode()).hexdigest()


def to_kit_claims(claims: SessionClaims) -> KitSessionClaims:
    """Convert LedgerGuard EdDSA SessionClaims into Enterprise AI Security Kit SessionClaims."""
    return KitSessionClaims(
        subject=claims.sub,
        agent_id=claims.agent_id,
        tenant_id=claims.tenant_id,
        scopes=claims.scopes,
        max_amount_cents=claims.max_usd_limit_cents,
        spiffe_id=claims.spiffe_id,
        run_id=claims.run_id,
        jti=claims.jti,
        expires_at=claims.exp,
        delegation_depth=claims.delegation_depth,
        delegated_by=claims.parent_jti or None,
    )


class LedgerGuardControlPlane:
    """Runtime adapter applying Enterprise AI Security Kit policies across LedgerGuard."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        policy_path: Path | None = None,
        rag: SecureRag | None = None,
        sandbox: ExecutionSandbox | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.policy_path = policy_path or resolve_tool_policy_path(self.settings)
        self.kit_issuer = KitTokenIssuer(_kit_signing_secret(self.settings))
        self.plane = ControlPlane(
            policy_path=self.policy_path,
            issuer=self.kit_issuer,
            rag=rag,
            sandbox=sandbox or ExecutionSandbox(),
            breaker=KitCircuitBreaker(),
            approval_ttl_seconds=self.settings.approval_hold_timeout_seconds,
        )
        delegation_path = self.policy_path.parent / "delegation-policy.yaml"
        self.delegation_policy: DelegationPolicy = (
            load_delegation_policy(delegation_path)
            if delegation_path.is_file()
            else DelegationPolicy(max_depth=3, max_ttl_seconds=self.settings.jwt_ttl_seconds)
        )
        self._kill_switch_engaged = bool(self.policy.bundle.kill_switch or self.settings.security_kill_switch)
        if self._kill_switch_engaged:
            self.plane.breaker.kill()

    @property
    def policy(self) -> PolicyEngine:
        return self.plane.policy

    @property
    def audit(self) -> AuditLog:
        return self.plane.audit

    @property
    def rag(self) -> SecureRag:
        return self.plane.rag

    @property
    def sandbox(self) -> ExecutionSandbox:
        return self.plane.sandbox

    @property
    def is_kill_switch_engaged(self) -> bool:
        return self._kill_switch_engaged

    def engage_kill_switch(self, *, actor: str = "operator", reason: str = "manual emergency stop") -> None:
        self._kill_switch_engaged = True
        self.plane.breaker.kill()
        self.audit.append(
            action="control_plane.kill_switch",
            decision="deny",
            actor=actor,
            tenant_id=self.settings.tenant_id,
            details={"engaged": True, "reason": redact_secrets(reason)},
        )

    def release_kill_switch(self, *, actor: str = "operator", reason: str = "verified recovery") -> None:
        self._kill_switch_engaged = False
        self.plane.breaker = KitCircuitBreaker()
        self.audit.append(
            action="control_plane.kill_switch",
            decision="allow",
            actor=actor,
            tenant_id=self.settings.tenant_id,
            details={"engaged": False, "reason": redact_secrets(reason)},
        )

    def check_kill_switch(self, *, run_id: str = "", actor: str = "reconciliation_engine") -> None:
        try:
            self.plane.breaker.check()
        except KillSwitchError as exc:
            self.audit.append(
                action="control_plane.kill_switch",
                decision="deny",
                actor=actor,
                tenant_id=self.settings.tenant_id,
                run_id=run_id,
                details={"code": exc.code, "reason": str(exc)},
            )
            raise PolicyError(str(exc), error_code="KILL_SWITCH", status=403) from exc

    def assert_model_allowed(self, model_id: str, *, run_id: str = "", actor: str = "ledgerguard-agent") -> None:
        """Fail closed if the configured LLM model is not on policies/tool-allowlist.yaml allowed_models."""
        self.check_kill_switch(run_id=run_id, actor=actor)
        if not self.policy.model_allowed(model_id):
            err = ModelDeniedError(f"model {model_id!r} is not on the approved allowlist")
            self.audit.append(
                action="model.allowlist",
                decision="deny",
                actor=actor,
                tenant_id=self.settings.tenant_id,
                run_id=run_id,
                details={"code": err.code, "model_id": model_id},
            )
            raise PolicyError(str(err), error_code="MODEL_DENIED", status=403) from err
        self.audit.append(
            action="model.allowlist",
            decision="allow",
            actor=actor,
            tenant_id=self.settings.tenant_id,
            run_id=run_id,
            details={"model_id": model_id},
        )

    def inspect_model_output(self, text: str, *, run_id: str = "", actor: str = "ledgerguard-agent") -> str:
        """Block secret-like values emitted in LLM text completions."""
        if not text:
            return text
        try:
            inspect_output(text)
        except GuardrailError as exc:
            self.audit.append(
                action="model.output_guardrail",
                decision="deny",
                actor=actor,
                tenant_id=self.settings.tenant_id,
                run_id=run_id,
                details={"code": exc.code, "reason": redact_secrets(str(exc))},
            )
            raise PolicyError(
                "model output contained a secret-like value and was blocked",
                error_code="MODEL_OUTPUT_BLOCKED",
                status=403,
            ) from exc
        return text

    def validate_tool_call(
        self,
        claims: SessionClaims,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        amount_cents: int | None = None,
    ) -> None:
        """Evaluate tool-allowlist.yaml (default-deny, admin prohibition, allowed_arguments, integer cents)."""
        kit_claims = to_kit_claims(claims)
        self.check_kill_switch(run_id=claims.run_id, actor=claims.agent_id)
        try:
            tool_policy = self.policy.tool_policy(tool_name)
            if tool_policy.admin:
                raise KitScopeError("administrative tools are unavailable to agent sessions")
            # For post_journal_entry, allow pre-draft lookup so LedgerGuard's own draft/hold flow handles
            # $500..$10,000 TigerBeetle PENDING holds while still validating argument keys, scopes, and strict ints.
            eval_amount = amount_cents
            if eval_amount is None and "amount_cents" in arguments:
                eval_amount = require_amount_cents(arguments["amount_cents"], "amount_cents")
            if tool_policy.max_amount_cents is not None and eval_amount is None:
                # Validate scopes, autonomy level, and argument allowlist even before draft amount resolution.
                if self.policy.bundle.autonomy_level <= 0:
                    raise PolicyDeniedError("autonomy level 0 denies tool execution")
                missing = tool_policy.scopes - kit_claims.scopes
                if missing:
                    raise KitScopeError(f"missing scopes: {sorted(missing)}")
                if tool_policy.allowed_arguments is not None:
                    extra = set(arguments) - tool_policy.allowed_arguments
                    if extra:
                        raise PolicyDeniedError(f"unexpected arguments: {sorted(extra)}")
            else:
                # Cap session limit to the policy's max reviewable ceiling ($10,000) so $500..$10,000 holds
                # proceed to TigerBeetle PENDING approval while >$10,000 hard-fails closed.
                effective_claims = KitSessionClaims(
                    subject=kit_claims.subject,
                    agent_id=kit_claims.agent_id,
                    tenant_id=kit_claims.tenant_id,
                    scopes=kit_claims.scopes,
                    max_amount_cents=max(kit_claims.max_amount_cents, tool_policy.max_amount_cents or 0),
                    spiffe_id=kit_claims.spiffe_id,
                    run_id=kit_claims.run_id,
                    jti=kit_claims.jti,
                    expires_at=kit_claims.expires_at,
                    delegation_depth=kit_claims.delegation_depth,
                    delegated_by=kit_claims.delegated_by,
                )
                call = ToolCall(name=tool_name, arguments=arguments, amount_cents=eval_amount)
                self.policy.evaluate_tool(effective_claims, call)
        except KitScopeError as exc:
            self._audit_kit_decision(kit_claims, tool_name, "deny", {"code": exc.code, "reason": str(exc)})
            raise ScopeViolationError(str(exc)) from exc
        except KitAmountError as exc:
            self._audit_kit_decision(kit_claims, tool_name, "deny", {"code": exc.code, "reason": str(exc)})
            raise AmountExceedsLimitError(str(exc)) from exc
        except SecurityError as exc:
            self._audit_kit_decision(kit_claims, tool_name, "deny", {"code": exc.code, "reason": str(exc)})
            raise PolicyError(str(exc), error_code=exc.code, status=403) from exc
        self._audit_kit_decision(
            kit_claims,
            tool_name,
            "allow",
            {"arguments": sorted(arguments), "amount_cents": amount_cents},
        )

    def verify_distinct_approver(
        self,
        approver_claims: SessionClaims,
        *,
        agent_subject: str = "ledgerguard-agent",
        agent_id: str = "ledgerguard-agent",
        tenant_id: str | None = None,
        run_id: str = "",
    ) -> None:
        """Enforce kit-human-approval invariants: distinct same-tenant principal, non-delegated, approvals:grant."""
        self.check_kill_switch(run_id=run_id, actor=approver_claims.sub)
        expected_tenant = tenant_id or self.settings.tenant_id
        kit_approver = to_kit_claims(approver_claims)
        if approver_claims.delegation_depth != 0:
            self._audit_kit_decision(
                kit_approver, "approval.verify", "deny", {"reason": "delegated session cannot grant approval"}
            )
            raise PolicyError("delegated sessions cannot grant human approvals", error_code="DELEGATED_APPROVER")
        if approver_claims.tenant_id != expected_tenant:
            self._audit_kit_decision(
                kit_approver, "approval.verify", "deny", {"reason": "cross-tenant approver denied"}
            )
            raise PolicyError("approver must belong to the same tenant", error_code="TENANT_ISOLATION")
        if approver_claims.sub == agent_subject or approver_claims.agent_id == agent_id:
            self._audit_kit_decision(kit_approver, "approval.verify", "deny", {"reason": "self-approval denied"})
            raise PolicyError("self-approval is denied", error_code="SELF_APPROVAL_DENIED")
        if "approvals:grant" not in approver_claims.scopes:
            self._audit_kit_decision(kit_approver, "approval.verify", "deny", {"reason": "missing approvals:grant"})
            raise ScopeViolationError("approver token requires approvals:grant scope")
        self._audit_kit_decision(
            kit_approver,
            "approval.verify",
            "allow",
            {"approver": approver_claims.sub, "run_id": run_id},
        )

    def register_document(self, doc: Document) -> None:
        self.rag.add(doc)

    def retrieve_document_for_model(self, claims: SessionClaims, doc_id: str) -> str:
        """Tenant- and classification-checked RAG retrieval returning tag-wrapped untrusted text."""
        kit_claims = to_kit_claims(claims)
        self.check_kill_switch(run_id=claims.run_id, actor=claims.agent_id)
        try:
            doc = self.rag.retrieve(kit_claims, doc_id)
            self.rag.assert_model_export(doc)
        except (TenantIsolationError, SecurityError) as exc:
            self._audit_kit_decision(kit_claims, "rag.retrieve_for_model", "deny", {"doc_id": doc_id, "code": exc.code})
            raise PolicyError(str(exc), error_code=exc.code, status=403) from exc
        self._audit_kit_decision(
            kit_claims, "rag.retrieve_for_model", "allow", {"doc_id": doc_id, "classification": doc.classification}
        )
        return wrap_untrusted(doc.body)

    def verify_audit_chain(self) -> bool:
        return self.audit.verify_chain()

    def _audit_kit_decision(
        self, claims: KitSessionClaims, action: str, decision: str, details: dict[str, Any]
    ) -> None:
        self.audit.append(
            action=action,
            decision=decision,
            actor=claims.agent_id,
            tenant_id=claims.tenant_id,
            subject=claims.subject,
            spiffe_id=claims.spiffe_id,
            run_id=claims.run_id,
            details=details,
        )
