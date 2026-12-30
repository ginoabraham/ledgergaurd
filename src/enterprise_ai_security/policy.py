"""Default-deny policy evaluation from YAML, with optional OPA."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from enterprise_ai_security.amounts import bound_amount_cents, require_amount_cents
from enterprise_ai_security.exceptions import AmountExceedsLimitError, PolicyDeniedError, ScopeViolationError
from enterprise_ai_security.models import SessionClaims, ToolCall


@dataclass(frozen=True)
class ToolPolicy:
    name: str
    scopes: frozenset[str]
    max_amount_cents: int | None
    require_approval_above_cents: int | None
    admin: bool
    allowed_arguments: frozenset[str] | None
    write: bool = False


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
    return require_amount_cents(value, field_name)


def _as_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise PolicyDeniedError(f"{field_name} must be a boolean")
    return value


def _as_str_list(value: Any, field_name: str) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item.strip() for item in value):
        raise PolicyDeniedError(f"{field_name} must be a list of non-empty strings")
    return value


ALLOWED_AUTONOMY_LEVELS = frozenset({0, 1, 2, 3})


@dataclass(frozen=True)
class ApprovalPolicy:
    required_when_amount_at_or_above: int | None = None
    timeout_seconds: int = 86400
    on_timeout: str = "deny"


def load_approval_policy(path: Path, *, fallback_timeout_seconds: int = 86400) -> ApprovalPolicy:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise PolicyDeniedError("human approval policy must be a mapping")
    section = raw.get("human_approval")
    if not isinstance(section, dict):
        raise PolicyDeniedError("human_approval section must be a mapping")
    timeout = section.get("timeout_seconds", fallback_timeout_seconds)
    if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
        raise PolicyDeniedError("human_approval.timeout_seconds must be a positive integer")
    on_timeout = section.get("on_timeout", "deny")
    if on_timeout != "deny":
        raise PolicyDeniedError("human_approval.on_timeout must be deny")
    required_when = section.get("required_when", [])
    if not isinstance(required_when, list):
        raise PolicyDeniedError("human_approval.required_when must be a list")
    threshold: int | None = None
    for entry in required_when:
        if not isinstance(entry, dict) or len(entry) != 1:
            raise PolicyDeniedError("each human_approval.required_when rule must be a single-key mapping")
        key, value = next(iter(entry.items()))
        if key in {"amount_cents_above", "amount_cents_at_or_above"}:
            checked = require_amount_cents(value, f"human_approval.{key}")
            threshold = checked if threshold is None else min(threshold, checked)
        elif key == "tool_admin":
            # Invariant check: admin tools remain denied to agent sessions; cannot be weakened.
            if not _as_bool(value, "human_approval.tool_admin"):
                raise PolicyDeniedError("human_approval.tool_admin cannot be false")
        elif key == "disposition":
            # Invariant check: approval holds always emit disposition "ask".
            if value != "ask":
                raise PolicyDeniedError("human_approval.disposition must be ask")
        else:
            raise PolicyDeniedError(f"unsupported human_approval.required_when rule: {key}")
    return ApprovalPolicy(
        required_when_amount_at_or_above=threshold,
        timeout_seconds=timeout,
        on_timeout=on_timeout,
    )


def load_policy(path: Path) -> PolicyBundle:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise PolicyDeniedError("policy file must be a mapping")
    default_action = raw.get("default_action", "deny")
    if default_action != "deny":
        raise PolicyDeniedError("default_action must be deny")
    tools_raw = raw.get("tools", [])
    if not isinstance(tools_raw, list):
        raise PolicyDeniedError("tools must be a list")
    tools: dict[str, ToolPolicy] = {}
    for item in tools_raw:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"].strip():
            raise PolicyDeniedError("each tool policy needs a non-empty name")
        name = item["name"]
        if name in tools:
            raise PolicyDeniedError(f"duplicate tool policy: {name}")
        scopes_list = _as_str_list(item.get("scopes"), f"{name}.scopes")
        if not scopes_list:
            raise PolicyDeniedError(f"{name}.scopes must not be empty")
        allowed_arguments_raw = item.get("allowed_arguments")
        allowed_arguments = (
            frozenset(_as_str_list(allowed_arguments_raw, f"{name}.allowed_arguments"))
            if allowed_arguments_raw is not None
            else None
        )
        max_amount = _as_int(item.get("max_amount_cents"), "max_amount_cents")
        approval_above = _as_int(
            item.get("require_approval_above_cents"),
            "require_approval_above_cents",
        )
        if max_amount is not None and approval_above is not None and approval_above > max_amount:
            raise PolicyDeniedError(f"{name}: require_approval_above_cents cannot exceed max_amount_cents")
        write_raw = item.get("write")
        write = (
            _as_bool(write_raw, f"{name}.write")
            if write_raw is not None
            else (max_amount is not None or approval_above is not None)
        )
        tools[name] = ToolPolicy(
            name=name,
            scopes=frozenset(scopes_list),
            max_amount_cents=max_amount,
            require_approval_above_cents=approval_above,
            admin=_as_bool(item.get("admin", False), "admin"),
            allowed_arguments=allowed_arguments,
            write=write,
        )
    denied_models = frozenset(name.lower() for name in _as_str_list(raw.get("denied_models", []), "denied_models"))
    allowed_models = frozenset(name.lower() for name in _as_str_list(raw.get("allowed_models", []), "allowed_models"))
    autonomy = raw.get("autonomy_level", 1)
    if isinstance(autonomy, bool) or not isinstance(autonomy, int) or autonomy not in ALLOWED_AUTONOMY_LEVELS:
        raise PolicyDeniedError("autonomy_level must be an integer between 0 and 3")
    return PolicyBundle(
        default_action=default_action,
        tools=tools,
        denied_models=denied_models,
        allowed_models=allowed_models,
        kill_switch=_as_bool(raw.get("kill_switch", False), "kill_switch"),
        autonomy_level=autonomy,
    )


class PolicyEngine:
    def __init__(self, bundle: PolicyBundle, *, approval_policy: ApprovalPolicy | None = None) -> None:
        self.bundle = bundle
        self.approval_policy = approval_policy

    def tool_policy(self, name: str) -> ToolPolicy:
        policy = self.bundle.tools.get(name)
        if policy is None:
            raise PolicyDeniedError(f"tool {name} is not on the allowlist")
        return policy

    def evaluate_tool(self, claims: SessionClaims, call: ToolCall) -> ToolPolicy:
        if not isinstance(call, ToolCall) or not isinstance(call.name, str) or not call.name.strip():
            raise PolicyDeniedError("tool call must be a valid ToolCall")
        if not isinstance(call.arguments, dict) or any(not isinstance(k, str) for k in call.arguments):
            raise PolicyDeniedError("tool arguments must be a mapping with string keys")
        if self.bundle.autonomy_level <= 0:
            raise PolicyDeniedError("autonomy level 0 denies tool execution")
        policy = self.tool_policy(call.name)
        if policy.admin:
            raise PolicyDeniedError("administrative tools are unavailable to agent sessions")
        missing = policy.scopes - claims.scopes
        if missing:
            raise ScopeViolationError(f"missing scopes: {sorted(missing)}")
        if policy.allowed_arguments is not None:
            extra = set(call.arguments) - policy.allowed_arguments
            if extra:
                raise PolicyDeniedError(f"unexpected arguments: {sorted(extra)}")
        amount = bound_amount_cents(call.amount_cents, call.arguments)
        if amount is not None:
            limit = claims.max_amount_cents
            if policy.max_amount_cents is not None:
                limit = min(limit, policy.max_amount_cents)
            if amount > limit:
                raise AmountExceedsLimitError("amount exceeds delegated limit")
        elif policy.max_amount_cents is not None or policy.require_approval_above_cents is not None:
            raise PolicyDeniedError("amount_cents is required for this tool")
        return policy

    def effective_approval_threshold(self, policy: ToolPolicy) -> int | None:
        candidates: list[int] = []
        if policy.require_approval_above_cents is not None:
            candidates.append(policy.require_approval_above_cents)
        if self.approval_policy is not None and self.approval_policy.required_when_amount_at_or_above is not None:
            candidates.append(self.approval_policy.required_when_amount_at_or_above)
        return min(candidates) if candidates else None

    def requires_approval(self, policy: ToolPolicy, amount: int | None) -> bool:
        if policy.admin:
            return True
        if self.bundle.autonomy_level == 0:
            return True
        if self.bundle.autonomy_level == 1:
            return (
                policy.write or policy.max_amount_cents is not None or policy.require_approval_above_cents is not None
            )
        if self.bundle.autonomy_level == 2:
            threshold = self.effective_approval_threshold(policy)
            return threshold is not None and amount is not None and amount >= threshold
        # Level 3 ("admin_only"): non-admin tools run without approval holds; admin tools remain denied above.
        return policy.admin

    def model_allowed(self, model_id: str) -> bool:
        if not isinstance(model_id, str) or not model_id.strip():
            return False
        lowered = model_id.lower()
        if any(marker in lowered for marker in self.bundle.denied_models):
            return False
        if not self.bundle.allowed_models or lowered not in self.bundle.allowed_models:
            return False
        return True
