"""Independent runtime enforcement for tools, models, retrieval, and delegation."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from enterprise_ai_security.audit import AuditLog
from enterprise_ai_security.circuit_breaker import CircuitBreaker
from enterprise_ai_security.delegation import delegate
from enterprise_ai_security.exceptions import (
    AmountExceedsLimitError,
    ApprovalRequiredError,
    KillSwitchError,
    PolicyDeniedError,
    ScopeViolationError,
    SecurityError,
)
from enterprise_ai_security.identity import TokenIssuer
from enterprise_ai_security.model_gateway import ModelGateway
from enterprise_ai_security.models import Decision, SessionClaims, ToolCall

__all__ = ["ControlPlane", "Decision", "ToolHandler"]
from enterprise_ai_security.policy import PolicyEngine, load_policy
from enterprise_ai_security.rag import Document, SecureRag
from enterprise_ai_security.sandbox import ExecutionSandbox

ToolHandler = Callable[[SessionClaims, dict[str, Any]], Any]


class ControlPlane:
    def __init__(
        self,
        *,
        policy_path: Path,
        issuer: TokenIssuer,
        rag: SecureRag | None = None,
        sandbox: ExecutionSandbox | None = None,
        breaker: CircuitBreaker | None = None,
    ) -> None:
        self.issuer = issuer
        self.policy = PolicyEngine(load_policy(policy_path))
        self.audit = AuditLog()
        self.rag = rag or SecureRag()
        self.sandbox = sandbox or ExecutionSandbox()
        self.breaker = breaker or CircuitBreaker()
        self.models = ModelGateway(self.policy)
        self._tools: dict[str, ToolHandler] = {}
        self._approvals: set[str] = set()
        if self.policy.bundle.kill_switch:
            self.breaker.kill()

    def register_tool(self, name: str, handler: ToolHandler) -> None:
        self._tools[name] = handler

    def approve(self, approval_id: str) -> None:
        self._approvals.add(approval_id)

    def _deny(
        self,
        *,
        claims: SessionClaims | None,
        action: str,
        error: SecurityError,
        tenant_id: str = "",
    ) -> Decision:
        event = self.audit.append(
            action=action,
            decision="deny",
            actor=claims.agent_id if claims else "anonymous",
            tenant_id=claims.tenant_id if claims else tenant_id,
            details={"code": error.code, "reason": str(error)},
        )
        return Decision(disposition="deny", code=error.code, reason=str(error), audit_id=event.event_id)

    def authorize_tool(self, token: str, call: ToolCall, *, approval_id: str | None = None) -> Decision:
        claims: SessionClaims | None = None
        try:
            self.breaker.before_call()
            claims = self.issuer.verify(token)
            policy = self.policy.evaluate_tool(claims, call)
            if (
                policy.require_approval_above_cents is not None
                and call.amount_cents is not None
                and call.amount_cents > policy.require_approval_above_cents
                and (approval_id is None or approval_id not in self._approvals)
            ):
                event = self.audit.append(
                    action=call.name,
                    decision="ask",
                    actor=claims.agent_id,
                    tenant_id=claims.tenant_id,
                    details={"amount_cents": call.amount_cents},
                )
                return Decision(
                    disposition="ask",
                    code="APPROVAL_REQUIRED",
                    reason="human approval is required",
                    audit_id=event.event_id,
                    obligations=("human_approval",),
                )
            event = self.audit.append(
                action=call.name,
                decision="allow",
                actor=claims.agent_id,
                tenant_id=claims.tenant_id,
                details={"arguments": sorted(call.arguments)},
            )
            return Decision(disposition="allow", code="ALLOW", reason="policy allowed", audit_id=event.event_id)
        except PolicyDeniedError as exc:
            message = str(exc)
            if "scope" in message:
                mapped: SecurityError = ScopeViolationError(message)
            elif "amount" in message:
                mapped = AmountExceedsLimitError(message)
            else:
                mapped = exc
            return self._deny(claims=claims, action=call.name, error=mapped)
        except (SecurityError, KillSwitchError) as exc:
            return self._deny(claims=claims, action=call.name, error=exc)

    def invoke_tool(
        self,
        token: str,
        call: ToolCall,
        *,
        approval_id: str | None = None,
    ) -> tuple[Decision, Any]:
        decision = self.authorize_tool(token, call, approval_id=approval_id)
        if decision.disposition == "ask":
            raise ApprovalRequiredError(decision.reason)
        if not decision.allowed:
            raise PolicyDeniedError(decision.reason, code=decision.code)
        handler = self._tools.get(call.name)
        if handler is None:
            raise PolicyDeniedError(f"tool {call.name} has no registered handler")
        claims = self.issuer.verify(token)
        try:
            result = handler(claims, call.arguments)
        except Exception:
            self.breaker.record_failure()
            raise
        self.breaker.record_success()
        return decision, result

    def complete(self, token: str, *, model_id: str, user_text: str, untrusted_document: str | None = None) -> str:
        claims = self.issuer.verify(token)
        self.breaker.before_call()
        try:
            output = self.models.complete(
                model_id=model_id,
                user_text=user_text,
                untrusted_document=untrusted_document,
            )
        except SecurityError as exc:
            self._deny(claims=claims, action="model.complete", error=exc)
            raise
        self.audit.append(
            action="model.complete",
            decision="allow",
            actor=claims.agent_id,
            tenant_id=claims.tenant_id,
            details={"model_id": model_id},
        )
        return output

    def retrieve(self, token: str, doc_id: str) -> Document:
        claims = self.issuer.verify(token)
        try:
            document = self.rag.retrieve(claims, doc_id)
        except SecurityError as exc:
            self._deny(claims=claims, action="rag.retrieve", error=exc)
            raise
        self.audit.append(
            action="rag.retrieve",
            decision="allow",
            actor=claims.agent_id,
            tenant_id=claims.tenant_id,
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
        claims = self.issuer.verify(token)
        try:
            child = delegate(
                self.issuer,
                claims,
                child_agent_id=child_agent_id,
                child_spiffe_id=child_spiffe_id,
                scopes=scopes,
                max_amount_cents=max_amount_cents,
                run_id=claims.run_id,
            )
        except SecurityError as exc:
            self._deny(claims=claims, action="agent.delegate", error=exc)
            raise
        self.audit.append(
            action="agent.delegate",
            decision="allow",
            actor=claims.agent_id,
            tenant_id=claims.tenant_id,
            details={"child_agent_id": child_agent_id, "scopes": scopes},
        )
        return child
