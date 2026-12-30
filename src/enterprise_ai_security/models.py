"""Typed request and decision models. Monetary values are integer cents."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

Disposition = Literal["allow", "deny", "modify", "ask", "defer"]


@dataclass(frozen=True)
class SessionClaims:
    subject: str
    agent_id: str
    tenant_id: str
    scopes: frozenset[str]
    max_amount_cents: int
    spiffe_id: str
    run_id: str
    jti: str
    expires_at: int
    delegation_depth: int = 0
    delegated_by: str | None = None


@dataclass(frozen=True)
class ToolCall:
    name: str
    arguments: dict[str, Any]
    amount_cents: int | None = None
    resource_id: str | None = None


@dataclass(frozen=True)
class Decision:
    disposition: Disposition
    code: str
    reason: str
    modified_arguments: dict[str, Any] | None = None
    audit_id: str = ""
    obligations: tuple[str, ...] = field(default_factory=tuple)

    @property
    def allowed(self) -> bool:
        return self.disposition in {"allow", "modify"}
