"""Agent-to-agent delegation cannot escalate scopes or amount limits."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from enterprise_ai_security.amounts import require_amount_cents
from enterprise_ai_security.exceptions import DelegationError, PolicyDeniedError, UnauthenticatedError
from enterprise_ai_security.identity import TokenIssuer, parse_spiffe_id
from enterprise_ai_security.models import SessionClaims

MAX_DELEGATION_DEPTH = 3
MAX_DELEGATION_TTL_SECONDS = 900


def _is_forbidden_delegated_scope(scope: str) -> bool:
    lowered = scope.strip().lower()
    if lowered == "approvals:grant":
        return True
    parts = lowered.split(":")
    return "admin" in parts


def _validate_requested_scopes(scopes: Any) -> frozenset[str]:
    if isinstance(scopes, (str, bytes)) or not isinstance(scopes, (Sequence, set, frozenset)):
        raise DelegationError("scopes must be a sequence of non-empty strings")
    validated: list[str] = []
    for scope in scopes:
        if not isinstance(scope, str) or not scope.strip():
            raise DelegationError("scopes must be a sequence of non-empty strings")
        validated.append(scope)
    return frozenset(validated)


@dataclass(frozen=True)
class DelegationPolicy:
    scopes_must_be_subset: bool = True
    amount_limit_must_not_increase: bool = True
    admin_scopes_forbidden: bool = True
    tenant_must_match: bool = True
    run_must_match: bool = True
    max_depth: int = MAX_DELEGATION_DEPTH
    max_ttl_seconds: int = MAX_DELEGATION_TTL_SECONDS


def _require_true(section: dict[str, object], key: str) -> bool:
    value = section.get(key, True)
    if not isinstance(value, bool):
        raise PolicyDeniedError(f"delegation.{key} must be a boolean")
    if not value:
        raise PolicyDeniedError(f"delegation.{key} cannot be weakened to false")
    return True


def load_delegation_policy(path: Path) -> DelegationPolicy:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise PolicyDeniedError("delegation policy must be a mapping")
    section = raw.get("delegation")
    if not isinstance(section, dict):
        raise PolicyDeniedError("delegation section must be a mapping")
    max_depth = section.get("max_depth", MAX_DELEGATION_DEPTH)
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
        raise PolicyDeniedError("delegation.max_depth must be a non-negative integer")
    max_ttl = section.get("max_ttl_seconds", MAX_DELEGATION_TTL_SECONDS)
    if isinstance(max_ttl, bool) or not isinstance(max_ttl, int) or max_ttl <= 0:
        raise PolicyDeniedError("delegation.max_ttl_seconds must be a positive integer")
    return DelegationPolicy(
        scopes_must_be_subset=_require_true(section, "scopes_must_be_subset"),
        amount_limit_must_not_increase=_require_true(section, "amount_limit_must_not_increase"),
        admin_scopes_forbidden=_require_true(section, "admin_scopes_forbidden"),
        tenant_must_match=_require_true(section, "tenant_must_match"),
        run_must_match=_require_true(section, "run_must_match"),
        max_depth=max_depth,
        max_ttl_seconds=max_ttl,
    )


def delegate(
    issuer: TokenIssuer,
    parent: SessionClaims,
    *,
    child_agent_id: str,
    child_spiffe_id: str,
    scopes: list[str],
    max_amount_cents: int,
    run_id: str,
    policy: DelegationPolicy | None = None,
) -> str:
    effective = DelegationPolicy() if policy is None else policy
    requested = _validate_requested_scopes(scopes)
    if effective.scopes_must_be_subset and not requested.issubset(parent.scopes):
        raise DelegationError("delegated scopes must be a subset of the parent session")
    if effective.admin_scopes_forbidden and any(_is_forbidden_delegated_scope(scope) for scope in requested):
        raise DelegationError("administrative or approval scopes cannot be delegated")
    try:
        checked_amount = require_amount_cents(max_amount_cents, "max_amount_cents")
    except PolicyDeniedError as exc:
        raise DelegationError("max_amount_cents must be a non-negative integer") from exc
    if effective.amount_limit_must_not_increase and checked_amount > parent.max_amount_cents:
        raise DelegationError("delegated amount limit cannot exceed the parent limit")
    parent_domain, _parent_path = parse_spiffe_id(parent.spiffe_id)
    try:
        child_domain, _child_path = parse_spiffe_id(child_spiffe_id)
    except UnauthenticatedError as exc:
        raise DelegationError(f"invalid child SPIFFE ID: {exc}") from exc
    if effective.tenant_must_match and child_domain != parent_domain:
        raise DelegationError("delegated SPIFFE ID must stay in the parent trust domain")
    if effective.run_must_match and run_id != parent.run_id:
        raise DelegationError("delegation must stay inside the parent run")
    if parent.delegation_depth >= effective.max_depth:
        raise DelegationError("delegation depth limit reached")
    remaining = parent.expires_at - issuer.now()
    if remaining <= 0:
        raise DelegationError("parent session has expired")
    try:
        return issuer.issue(
            subject=parent.subject,
            agent_id=child_agent_id,
            tenant_id=parent.tenant_id,
            scopes=sorted(requested),
            max_amount_cents=checked_amount,
            spiffe_id=child_spiffe_id,
            run_id=run_id,
            ttl_seconds=min(effective.max_ttl_seconds, remaining),
            delegated_by=parent.agent_id,
            parent_jti=parent.jti,
            delegation_depth=parent.delegation_depth + 1,
        )
    except (ValueError, TypeError) as exc:
        raise DelegationError(str(exc)) from exc
