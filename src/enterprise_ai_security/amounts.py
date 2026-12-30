"""Integer-cent monetary checks. Floats, bools, and negatives are rejected."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from enterprise_ai_security.exceptions import PolicyDeniedError


def require_amount_cents(value: Any, field_name: str = "amount_cents") -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PolicyDeniedError(f"{field_name} must be a non-negative integer")
    return value


def _validate_nested_amounts(value: Any, active: set[int], path: str = "arguments") -> None:
    if isinstance(value, Mapping):
        obj_id = id(value)
        if obj_id in active:
            raise PolicyDeniedError("tool arguments must not be cyclic")
        active.add(obj_id)
        try:
            for key, item in value.items():
                field_path = f"{path}.{key}"
                if isinstance(key, str) and (key == "amount_cents" or key.endswith("_cents")):
                    require_amount_cents(item, field_path)
                else:
                    _validate_nested_amounts(item, active, field_path)
        finally:
            active.remove(obj_id)
    elif isinstance(value, (list, tuple)):
        obj_id = id(value)
        if obj_id in active:
            raise PolicyDeniedError("tool arguments must not be cyclic")
        active.add(obj_id)
        try:
            for idx, item in enumerate(value):
                _validate_nested_amounts(item, active, f"{path}[{idx}]")
        finally:
            active.remove(obj_id)


def bound_amount_cents(call_amount: Any, arguments: dict[str, Any]) -> int | None:
    _validate_nested_amounts(arguments, set())
    has_argument = "amount_cents" in arguments
    if not has_argument and call_amount is None:
        return None
    if has_argument and arguments["amount_cents"] is None:
        raise PolicyDeniedError("amount_cents must be a non-negative integer")
    if call_amount is None or not has_argument:
        raise PolicyDeniedError("amount_cents must be present on the call and in the arguments")
    checked_call = require_amount_cents(call_amount)
    checked_argument = require_amount_cents(arguments["amount_cents"])
    if checked_call != checked_argument:
        raise PolicyDeniedError("amount_cents does not match the tool arguments")
    return checked_call
