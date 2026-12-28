"""Agent-to-agent delegation cannot escalate scopes or amount limits."""

from __future__ import annotations

from enterprise_ai_security.exceptions import DelegationError
from enterprise_ai_security.identity import TokenIssuer
from enterprise_ai_security.models import SessionClaims


def delegate(
    issuer: TokenIssuer,
    parent: SessionClaims,
    *,
    child_agent_id: str,
    child_spiffe_id: str,
    scopes: list[str],
    max_amount_cents: int,
    run_id: str,
) -> str:
    requested = frozenset(scopes)
    if not requested.issubset(parent.scopes):
        raise DelegationError("delegated scopes must be a subset of the parent session")
    if "agent:admin" in requested or any(scope.endswith(":admin") for scope in requested):
        raise DelegationError("administrative scopes cannot be delegated")
    if not isinstance(max_amount_cents, int) or isinstance(max_amount_cents, bool):
        raise DelegationError("max_amount_cents must be an integer")
    if max_amount_cents > parent.max_amount_cents:
        raise DelegationError("delegated amount limit cannot exceed the parent limit")
    if run_id != parent.run_id:
        raise DelegationError("delegation must stay inside the parent run")
    return issuer.issue(
        subject=parent.subject,
        agent_id=child_agent_id,
        tenant_id=parent.tenant_id,
        scopes=sorted(requested),
        max_amount_cents=max_amount_cents,
        spiffe_id=child_spiffe_id,
        run_id=run_id,
        delegated_by=parent.agent_id,
    )
