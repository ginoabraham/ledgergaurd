"""Independent runtime enforcement for tools, models, retrieval, and delegation."""

from __future__ import annotations

import copy
import hashlib
import json
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from enterprise_ai_security.amounts import bound_amount_cents
from enterprise_ai_security.audit import AuditLog
from enterprise_ai_security.circuit_breaker import CircuitBreaker
from enterprise_ai_security.delegation import DelegationPolicy, delegate, load_delegation_policy
from enterprise_ai_security.exceptions import (
    ApprovalRequiredError,
    PolicyDeniedError,
    ScopeViolationError,
    SecurityError,
    TenantIsolationError,
)
from enterprise_ai_security.guardrails import redact_secrets
from enterprise_ai_security.identity import TokenIssuer
from enterprise_ai_security.model_gateway import MockModel, ModelGateway
from enterprise_ai_security.models import Decision, SessionClaims, ToolCall
from enterprise_ai_security.policy import ApprovalPolicy, PolicyEngine, load_approval_policy, load_policy
from enterprise_ai_security.rag import Document, SecureRag
from enterprise_ai_security.sandbox import ExecutionSandbox, validate_argv

ToolHandler = Callable[[SessionClaims, dict[str, Any]], Any]

__all__ = ["ControlPlane", "Decision", "ToolHandler"]


@dataclass
class ApprovalRecord:
    approval_id: str
    tool: str
    actor: str
    subject: str
    tenant_id: str
    run_id: str
    approver: str
    amount_cents: int | None
    args_hash: str
    expires_at: int
    used: bool = False


def _ensure_strict_json_keys(value: Any, active: set[int]) -> None:
    if isinstance(value, dict):
        obj_id = id(value)
        if obj_id in active:
            raise PolicyDeniedError("tool arguments must not be cyclic")
        active.add(obj_id)
        try:
            for key, item in value.items():
                if not isinstance(key, str):
                    raise PolicyDeniedError("tool argument keys must be strings")
                _ensure_strict_json_keys(item, active)
        finally:
            active.remove(obj_id)
    elif isinstance(value, (list, tuple)):
        obj_id = id(value)
        if obj_id in active:
            raise PolicyDeniedError("tool arguments must not be cyclic")
        active.add(obj_id)
        try:
            for item in value:
                _ensure_strict_json_keys(item, active)
        finally:
            active.remove(obj_id)


def _args_hash(arguments: dict[str, Any]) -> str:
    _ensure_strict_json_keys(arguments, set())
    try:
        encoded = json.dumps(arguments, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise PolicyDeniedError("tool arguments must be strictly JSON-serializable") from exc
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _snapshot_call(call: ToolCall) -> ToolCall:
    if not isinstance(call, ToolCall) or not isinstance(call.name, str) or not call.name.strip():
        raise PolicyDeniedError("tool call must be a valid ToolCall")
    if not isinstance(call.arguments, dict) or any(not isinstance(k, str) for k in call.arguments):
        raise PolicyDeniedError("tool arguments must be a mapping with string keys")
    _ensure_strict_json_keys(call.arguments, set())
    try:
        copied = copy.deepcopy(call.arguments)
    except Exception as exc:
        raise PolicyDeniedError("tool arguments could not be safely snapshotted") from exc
    return ToolCall(
        name=call.name,
        arguments=copied,
        amount_cents=call.amount_cents,
        resource_id=call.resource_id,
    )


class ControlPlane:
    def __init__(
        self,
        *,
        policy_path: Path,
        issuer: TokenIssuer,
        rag: SecureRag | None = None,
        sandbox: ExecutionSandbox | None = None,
        breaker: CircuitBreaker | None = None,
        model: MockModel | None = None,
        approval_ttl_seconds: int = 86400,
    ) -> None:
        if (
            isinstance(approval_ttl_seconds, bool)
            or not isinstance(approval_ttl_seconds, int)
            or approval_ttl_seconds <= 0
        ):
            raise ValueError("approval_ttl_seconds must be a positive integer")
        self.issuer = issuer
        approval_path = policy_path.parent / "human-approval-policy.yaml"
        self._approval_policy = (
            load_approval_policy(approval_path, fallback_timeout_seconds=approval_ttl_seconds)
            if approval_path.is_file()
            else ApprovalPolicy(timeout_seconds=approval_ttl_seconds)
        )
        delegation_path = policy_path.parent / "delegation-policy.yaml"
        self._delegation_policy = (
            load_delegation_policy(delegation_path) if delegation_path.is_file() else DelegationPolicy()
        )
        self.policy = PolicyEngine(load_policy(policy_path), approval_policy=self._approval_policy)
        self.audit = AuditLog()
        if rag is not None:
            self.rag = rag
        else:
            classification_path = policy_path.parent / "data-classification.yaml"
            self.rag = SecureRag(
                classification_policy_path=classification_path if classification_path.is_file() else None,
            )
        self.sandbox = sandbox or ExecutionSandbox()
        self.breaker = breaker or CircuitBreaker()
        self.models = ModelGateway(self.policy, model=model)
        self._tools: dict[str, ToolHandler] = {}
        self._tools_lock = threading.Lock()
        self._approvals: dict[str, ApprovalRecord] = {}
        self._approval_lock = threading.Lock()
        self._approval_ttl_seconds = self._approval_policy.timeout_seconds
        if self.policy.bundle.kill_switch:
            self.breaker.kill()

    def _audit(
        self,
        *,
        claims: SessionClaims | None,
        action: str,
        decision: str,
        details: dict[str, Any],
        tenant_id: str = "",
    ) -> Any:
        return self.audit.append(
            action=action,
            decision=decision,
            actor=claims.agent_id if claims else "anonymous",
            tenant_id=claims.tenant_id if claims else tenant_id,
            subject=claims.subject if claims else "",
            spiffe_id=claims.spiffe_id if claims else "",
            run_id=claims.run_id if claims else "",
            details=details,
        )

    def register_tool(self, name: str, handler: ToolHandler) -> None:
        with self._tools_lock:
            self._tools[name] = handler

    def _prune_expired_approvals_locked(self, now: int) -> None:
        expired = [key for key, record in self._approvals.items() if record.expires_at <= now]
        for key in expired:
            del self._approvals[key]

    def approve(
        self,
        approval_id: str,
        *,
        token: str,
        approver_token: str,
        call: ToolCall,
    ) -> None:
        claims: SessionClaims | None = None
        try:
            self.breaker.check()
            if not isinstance(approval_id, str) or not approval_id.strip():
                raise PolicyDeniedError("approval_id must be a non-empty string")
            claims = self.issuer.verify(token)
            approver_claims = self.issuer.verify(approver_token)
            if approver_claims.delegation_depth != 0:
                raise PolicyDeniedError("delegated sessions cannot grant human approvals")
            if approver_claims.tenant_id != claims.tenant_id:
                raise TenantIsolationError("approver must belong to the same tenant")
            if approver_claims.subject == claims.subject or approver_claims.agent_id == claims.agent_id:
                raise PolicyDeniedError("self-approval is denied")
            if "approvals:grant" not in approver_claims.scopes:
                raise ScopeViolationError("approver token requires approvals:grant scope")
            snapshot = _snapshot_call(call)
            self.policy.evaluate_tool(claims, snapshot)
            amount = bound_amount_cents(snapshot.amount_cents, snapshot.arguments)
            args_digest = _args_hash(snapshot.arguments)
            now = self.issuer.now()
            with self._approval_lock:
                self._prune_expired_approvals_locked(now)
                if approval_id in self._approvals:
                    raise PolicyDeniedError("approval_id already exists")
                self._approvals[approval_id] = ApprovalRecord(
                    approval_id=approval_id,
                    tool=snapshot.name,
                    actor=claims.agent_id,
                    subject=claims.subject,
                    tenant_id=claims.tenant_id,
                    run_id=claims.run_id,
                    approver=approver_claims.subject,
                    amount_cents=amount,
                    args_hash=args_digest,
                    expires_at=now + self._approval_ttl_seconds,
                )
        except SecurityError as exc:
            self._deny(claims=claims, action="approval.grant", error=exc)
            raise
        self._audit(
            claims=claims,
            action="approval.grant",
            decision="allow",
            details={
                "approval_id": approval_id,
                "tool": snapshot.name,
                "amount_cents": amount,
                "approver": approver_claims.subject,
            },
        )

    def _approval_matches_locked(
        self,
        approval_id: str | None,
        claims: SessionClaims,
        call: ToolCall,
        amount: int | None,
    ) -> ApprovalRecord | None:
        if approval_id is None:
            return None
        record = self._approvals.get(approval_id)
        if record is None or record.used or record.expires_at <= self.issuer.now():
            return None
        if (
            record.tool == call.name
            and record.actor == claims.agent_id
            and record.subject == claims.subject
            and record.tenant_id == claims.tenant_id
            and record.run_id == claims.run_id
            and record.amount_cents == amount
            and record.args_hash == _args_hash(call.arguments)
        ):
            return record
        return None

    def _deny(
        self,
        *,
        claims: SessionClaims | None,
        action: str,
        error: SecurityError,
        tenant_id: str = "",
    ) -> Decision:
        safe_reason = redact_secrets(str(error))
        event = self._audit(
            claims=claims,
            action=action,
            decision="deny",
            tenant_id=tenant_id,
            details={"code": error.code, "reason": safe_reason},
        )
        return Decision(disposition="deny", code=error.code, reason=safe_reason, audit_id=event.event_id)

    def _authorize_tool_internal(
        self,
        token: str,
        call: ToolCall,
        *,
        approval_id: str | None = None,
        require_handler: bool = False,
        consume_approval: bool = False,
        acquire_probe: bool = False,
    ) -> tuple[Decision, SessionClaims | None, ToolHandler | None, SecurityError | None, dict[str, Any] | None]:
        claims: SessionClaims | None = None
        probe_acquired = False
        action_name = call.name if isinstance(call, ToolCall) and isinstance(call.name, str) and call.name else "tool"
        try:
            if acquire_probe:
                self.breaker.before_call()
                probe_acquired = True
            else:
                self.breaker.check()
            claims = self.issuer.verify(token)
            snapshot = _snapshot_call(call)
            action_name = snapshot.name
            policy = self.policy.evaluate_tool(claims, snapshot)
            amount = bound_amount_cents(snapshot.amount_cents, snapshot.arguments)
            needs_approval = self.policy.requires_approval(policy, amount)
            handler: ToolHandler | None = None
            if require_handler:
                with self._tools_lock:
                    handler = self._tools.get(snapshot.name)
                if handler is None:
                    raise PolicyDeniedError(f"tool {snapshot.name} has no registered handler")
            if needs_approval:
                with self._approval_lock:
                    record = self._approval_matches_locked(approval_id, claims, snapshot, amount)
                    if record is None:
                        if probe_acquired:
                            self.breaker.release_probe()
                            probe_acquired = False
                        event = self._audit(
                            claims=claims,
                            action=snapshot.name,
                            decision="ask",
                            details={"amount_cents": amount},
                        )
                        return (
                            Decision(
                                disposition="ask",
                                code="APPROVAL_REQUIRED",
                                reason="human approval is required",
                                audit_id=event.event_id,
                                obligations=("human_approval",),
                            ),
                            claims,
                            None,
                            None,
                            None,
                        )
                    if consume_approval:
                        record.used = True
            event = self._audit(
                claims=claims,
                action=snapshot.name,
                decision="allow",
                details={"arguments": sorted(snapshot.arguments)},
            )
            return (
                Decision(disposition="allow", code="ALLOW", reason="policy allowed", audit_id=event.event_id),
                claims,
                handler,
                None,
                snapshot.arguments,
            )
        except SecurityError as exc:
            if probe_acquired:
                self.breaker.release_probe()
            return self._deny(claims=claims, action=action_name, error=exc), claims, None, exc, None
        except Exception:
            if probe_acquired:
                self.breaker.release_probe()
            raise

    def authorize_tool(self, token: str, call: ToolCall, *, approval_id: str | None = None) -> Decision:
        decision, _claims, _handler, _error, _args = self._authorize_tool_internal(
            token,
            call,
            approval_id=approval_id,
            require_handler=False,
            consume_approval=False,
            acquire_probe=False,
        )
        return decision

    def invoke_tool(
        self,
        token: str,
        call: ToolCall,
        *,
        approval_id: str | None = None,
    ) -> tuple[Decision, Any]:
        decision, claims, handler, denied_error, safe_arguments = self._authorize_tool_internal(
            token,
            call,
            approval_id=approval_id,
            require_handler=True,
            consume_approval=True,
            acquire_probe=True,
        )
        if decision.disposition == "ask":
            raise ApprovalRequiredError(decision.reason)
        if not decision.allowed:
            if denied_error is not None:
                raise denied_error
            raise PolicyDeniedError(decision.reason, code=decision.code)
        assert claims is not None and handler is not None and safe_arguments is not None
        try:
            result = handler(claims, safe_arguments)
        except Exception:
            self.breaker.record_failure()
            self._audit(
                claims=claims,
                action=call.name,
                decision="error",
                details={"outcome": "failure"},
            )
            raise
        self.breaker.record_success()
        self._audit(
            claims=claims,
            action=call.name,
            decision="allow",
            details={"outcome": "success"},
        )
        return decision, result

    def run_command(
        self,
        token: str,
        argv: Sequence[str],
        *,
        tool_name: str = "run_command",
        cwd: Path | None = None,
        approval_id: str | None = None,
    ) -> str:
        claims: SessionClaims | None = None
        try:
            self.breaker.check()
            claims = self.issuer.verify(token)
            if self.policy.bundle.autonomy_level <= 0:
                raise PolicyDeniedError("autonomy level 0 denies tool execution")
            tool_policy = self.policy.tool_policy(tool_name)
            if tool_policy.admin:
                raise PolicyDeniedError("administrative tools are unavailable to agent sessions")
            missing = tool_policy.scopes - claims.scopes
            if missing:
                raise ScopeViolationError(f"missing scopes: {sorted(missing)}")
            validated_argv = validate_argv(argv)
            resolved_cwd = self.sandbox.validate_cwd(cwd)
        except SecurityError as exc:
            self._deny(claims=claims, action=tool_name, error=exc)
            raise
        arguments: dict[str, Any] = {"argv": validated_argv}
        if resolved_cwd is not None:
            arguments["cwd"] = str(resolved_cwd)
        call = ToolCall(name=tool_name, arguments=arguments)
        decision, claims, _handler, denied_error, _args = self._authorize_tool_internal(
            token,
            call,
            approval_id=approval_id,
            require_handler=False,
            consume_approval=True,
            acquire_probe=True,
        )
        if decision.disposition == "ask":
            raise ApprovalRequiredError(decision.reason)
        if not decision.allowed:
            if denied_error is not None:
                raise denied_error
            raise PolicyDeniedError(decision.reason, code=decision.code)
        assert claims is not None
        try:
            output = self.sandbox.run(validated_argv, cwd=resolved_cwd)
        except SecurityError as exc:
            self.breaker.release_probe()
            self._deny(claims=claims, action=tool_name, error=exc)
            raise
        except Exception:
            self.breaker.record_failure()
            self._audit(
                claims=claims,
                action=tool_name,
                decision="error",
                details={"outcome": "failure"},
            )
            raise
        self.breaker.record_success()
        self._audit(
            claims=claims,
            action=tool_name,
            decision="allow",
            details={"outcome": "success"},
        )
        return output

    def complete(
        self,
        token: str,
        *,
        model_id: str,
        user_text: str,
        untrusted_document: str | None = None,
        document: Document | None = None,
    ) -> str:
        claims: SessionClaims | None = None
        probe_acquired = False
        try:
            claims = self.issuer.verify(token)
            self.breaker.before_call()
            probe_acquired = True
            if untrusted_document is not None and document is not None:
                raise PolicyDeniedError("pass either untrusted_document or document, not both")
            document_text = untrusted_document
            if document is not None:
                self.rag.authorize_document(claims, document)
                self.rag.assert_model_export(document)
                document_text = document.body
            output = self.models.complete(
                model_id=model_id,
                user_text=user_text,
                untrusted_document=document_text,
            )
        except SecurityError as exc:
            if probe_acquired:
                self.breaker.release_probe()
            self._deny(claims=claims, action="model.complete", error=exc)
            raise
        except Exception:
            if probe_acquired:
                self.breaker.record_failure()
            self._audit(
                claims=claims,
                action="model.complete",
                decision="error",
                details={"outcome": "failure", "model_id": model_id},
            )
            raise
        self.breaker.record_success()
        self._audit(
            claims=claims,
            action="model.complete",
            decision="allow",
            details={"model_id": model_id},
        )
        return output

    def retrieve(self, token: str, doc_id: str) -> Document:
        claims: SessionClaims | None = None
        probe_acquired = False
        try:
            claims = self.issuer.verify(token)
            self.breaker.before_call()
            probe_acquired = True
            document = self.rag.retrieve(claims, doc_id)
        except SecurityError as exc:
            if probe_acquired:
                self.breaker.release_probe()
            self._deny(claims=claims, action="rag.retrieve", error=exc)
            raise
        except Exception:
            if probe_acquired:
                self.breaker.record_failure()
            self._audit(
                claims=claims,
                action="rag.retrieve",
                decision="error",
                details={"outcome": "failure", "doc_id": doc_id},
            )
            raise
        self.breaker.record_success()
        self._audit(
            claims=claims,
            action="rag.retrieve",
            decision="allow",
            details={"doc_id": doc_id},
        )
        return document

    def retrieve_for_model(self, token: str, doc_id: str) -> Document:
        claims: SessionClaims | None = None
        probe_acquired = False
        try:
            claims = self.issuer.verify(token)
            self.breaker.before_call()
            probe_acquired = True
            document = self.rag.retrieve(claims, doc_id)
        except SecurityError as exc:
            if probe_acquired:
                self.breaker.release_probe()
            self._deny(claims=claims, action="rag.retrieve", error=exc)
            raise
        except Exception:
            if probe_acquired:
                self.breaker.record_failure()
            self._audit(
                claims=claims,
                action="rag.retrieve",
                decision="error",
                details={"outcome": "failure", "doc_id": doc_id},
            )
            raise
        self.breaker.record_success()
        self._audit(
            claims=claims,
            action="rag.retrieve",
            decision="allow",
            details={"doc_id": doc_id},
        )
        try:
            self.rag.assert_model_export(document)
        except SecurityError as exc:
            self._deny(claims=claims, action="rag.model_export", error=exc)
            raise
        self._audit(
            claims=claims,
            action="rag.model_export",
            decision="allow",
            details={"doc_id": doc_id},
        )
        return document

    def delegate_session(
        self,
        token: str,
        *,
        child_agent_id: str,
        child_spiffe_id: str,
        scopes: list[str],
        max_amount_cents: int,
    ) -> str:
        claims: SessionClaims | None = None
        probe_acquired = False
        try:
            claims = self.issuer.verify(token)
            self.breaker.before_call()
            probe_acquired = True
            child = delegate(
                self.issuer,
                claims,
                child_agent_id=child_agent_id,
                child_spiffe_id=child_spiffe_id,
                scopes=scopes,
                max_amount_cents=max_amount_cents,
                run_id=claims.run_id,
                policy=self._delegation_policy,
            )
        except SecurityError as exc:
            if probe_acquired:
                self.breaker.release_probe()
            self._deny(claims=claims, action="agent.delegate", error=exc)
            raise
        except Exception:
            if probe_acquired:
                self.breaker.record_failure()
            self._audit(
                claims=claims,
                action="agent.delegate",
                decision="error",
                details={"outcome": "failure", "child_agent_id": child_agent_id},
            )
            raise
        self.breaker.record_success()
        self._audit(
            claims=claims,
            action="agent.delegate",
            decision="allow",
            details={"child_agent_id": child_agent_id, "scopes": scopes},
        )
        return child
