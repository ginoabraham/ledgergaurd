"""AGT-compatible wrapper: evaluate policy before the tool runs."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

from enterprise_ai_security.control_plane import ControlPlane
from enterprise_ai_security.identity import TokenIssuer
from enterprise_ai_security.models import ToolCall

F = TypeVar("F", bound=Callable[..., Any])


def govern(
    tool: F,
    *,
    policy: str | Path,
    issuer: TokenIssuer,
    token: str,
    tool_name: str | None = None,
) -> Callable[..., Any]:
    """Wrap a tool so every call is authorized before execution.

    This is the kit's native wrapper. If Microsoft Agent Governance Toolkit
    is installed, `adapters.agt.govern_with_agt` can apply that engine
    instead. The native path does not import AGT.
    """
    plane = ControlPlane(policy_path=Path(policy), issuer=issuer)
    name = tool_name or getattr(tool, "__name__", "anonymous_tool")

    def handler(_claims: Any, arguments: dict[str, Any]) -> Any:
        return tool(**arguments)

    plane.register_tool(name, handler)

    def wrapped(**kwargs: Any) -> Any:
        amount = kwargs.get("amount_cents")
        call = ToolCall(
            name=name,
            arguments=kwargs,
            amount_cents=amount if isinstance(amount, int) and not isinstance(amount, bool) else None,
        )
        _decision, result = plane.invoke_tool(token, call)
        return result

    wrapped.__name__ = f"governed_{name}"
    return wrapped
