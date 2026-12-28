"""Default-deny policy evaluation from YAML, with optional OPA."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from enterprise_ai_security.exceptions import PolicyDeniedError
from enterprise_ai_security.models import SessionClaims, ToolCall


@dataclass(frozen=True)
class ToolPolicy:
    name: str
    scopes: frozenset[str]
    max_amount_cents: int | None
    require_approval_above_cents: int | None
    admin: bool
    allowed_arguments: frozenset[str] | None


@dataclass(frozen=True)
class PolicyBundle:
    default_action: str
    tools: dict[str, ToolPolicy]
    denied_models: frozenset[str]
    allowed_models: frozenset[str]
    kill_switch: bool
    autonomy_level: int


def _as_int(value: Any, field_name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyDeniedError(f"{field_name} must be an integer")
    return value


def load_policy(path: Path) -> PolicyBundle:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise PolicyDeniedError("policy file must be a mapping")
    default_action = str(raw.get("default_action", "deny"))
    if default_action != "deny":
        raise PolicyDeniedError("default_action must be deny")
    tools: dict[str, ToolPolicy] = {}
    for item in raw.get("tools", []):
        if not isinstance(item, dict) or "name" not in item:
            raise PolicyDeniedError("each tool policy needs a name")
        allowed_arguments = item.get("allowed_arguments")
        tools[str(item["name"])] = ToolPolicy(
            name=str(item["name"]),
            scopes=frozenset(str(scope) for scope in item.get("scopes", [])),
            max_amount_cents=_as_int(item.get("max_amount_cents"), "max_amount_cents"),
            require_approval_above_cents=_as_int(
                item.get("require_approval_above_cents"),
                "require_approval_above_cents",
            ),
            admin=bool(item.get("admin", False)),
            allowed_arguments=(
                frozenset(str(arg) for arg in allowed_arguments) if allowed_arguments is not None else None
            ),
        )
    denied_models = frozenset(str(name).lower() for name in raw.get("denied_models", []))
    allowed_models = frozenset(str(name).lower() for name in raw.get("allowed_models", []))
    return PolicyBundle(
        default_action=default_action,
        tools=tools,
        denied_models=denied_models,
        allowed_models=allowed_models,
        kill_switch=bool(raw.get("kill_switch", False)),
        autonomy_level=int(raw.get("autonomy_level", 1)),
    )


class PolicyEngine:
    def __init__(self, bundle: PolicyBundle) -> None:
        self.bundle = bundle

    def tool_policy(self, name: str) -> ToolPolicy:
        policy = self.bundle.tools.get(name)
        if policy is None:
            raise PolicyDeniedError(f"tool {name} is not on the allowlist")
        return policy

    def evaluate_tool(self, claims: SessionClaims, call: ToolCall) -> ToolPolicy:
        policy = self.tool_policy(call.name)
        if policy.admin:
            raise PolicyDeniedError("administrative tools are unavailable to agent sessions")
        missing = policy.scopes - claims.scopes
        if missing:
            raise PolicyDeniedError(f"missing scopes: {sorted(missing)}")
        if policy.allowed_arguments is not None:
            extra = set(call.arguments) - policy.allowed_arguments
            if extra:
                raise PolicyDeniedError(f"unexpected arguments: {sorted(extra)}")
        if call.amount_cents is not None:
            if isinstance(call.amount_cents, bool) or not isinstance(call.amount_cents, int):
                raise PolicyDeniedError("amount_cents must be an integer")
            limit = claims.max_amount_cents
            if policy.max_amount_cents is not None:
                limit = min(limit, policy.max_amount_cents)
            if call.amount_cents > limit:
                raise PolicyDeniedError("amount exceeds delegated limit")
        return policy

    def model_allowed(self, model_id: str) -> bool:
        lowered = model_id.lower()
        if any(marker in lowered for marker in ("claude", "anthropic")):
            return False
        if any(marker in lowered for marker in self.bundle.denied_models):
            return False
        if self.bundle.allowed_models and lowered not in self.bundle.allowed_models:
            return False
        return True
