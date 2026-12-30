"""AGT-compatible wrapper: evaluate policy before the tool runs."""

from __future__ import annotations

import inspect
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, TypeVar

from enterprise_ai_security.control_plane import ControlPlane
from enterprise_ai_security.exceptions import PolicyDeniedError
from enterprise_ai_security.identity import TokenIssuer
from enterprise_ai_security.models import ToolCall

F = TypeVar("F", bound=Callable[..., Any])


class GovernedTool:
    """Callable wrapper bound to a ControlPlane with explicit approval/token support."""

    def __init__(
        self,
        *,
        name: str,
        plane: ControlPlane,
        token: str | None,
        token_provider: Callable[[], str] | None,
        approval_id: str | None,
        wrapped: Callable[..., Any] | None = None,
    ) -> None:
        self.__name__ = f"governed_{name}"
        self.tool_name = name
        self.control_plane = plane
        self._token = token
        self._token_provider = token_provider
        self._approval_id = approval_id
        if wrapped is not None:
            self.__wrapped__ = wrapped
            self.__doc__ = getattr(wrapped, "__doc__", None)
            annotations = getattr(wrapped, "__annotations__", None)
            if isinstance(annotations, dict):
                self.__annotations__ = dict(annotations)
            try:
                self.__signature__ = inspect.signature(wrapped)
            except (TypeError, ValueError):
                pass

    def _resolve_token(self, override: str | None) -> str:
        if override is not None:
            return override
        if self._token_provider is not None:
            return self._token_provider()
        if self._token is not None:
            return self._token
        raise ValueError("a session token or token_provider is required")

    def invoke(
        self,
        arguments: dict[str, Any],
        *,
        token: str | None = None,
        approval_id: str | None = None,
    ) -> Any:
        if not isinstance(arguments, Mapping):
            raise PolicyDeniedError("tool arguments must be a mapping")
        args_dict = dict(arguments)
        call = ToolCall(
            name=self.tool_name,
            arguments=args_dict,
            amount_cents=args_dict.get("amount_cents"),
        )
        effective_approval = self._approval_id if approval_id is None else approval_id
        _decision, result = self.control_plane.invoke_tool(
            self._resolve_token(token),
            call,
            approval_id=effective_approval,
        )
        return result

    def __call__(self, **kwargs: Any) -> Any:
        return self.invoke(kwargs)


def govern(
    tool: F,
    *,
    policy: str | Path | None = None,
    issuer: TokenIssuer | None = None,
    token: str | None = None,
    tool_name: str | None = None,
    plane: ControlPlane | None = None,
    token_provider: Callable[[], str] | None = None,
    approval_id: str | None = None,
) -> GovernedTool:
    """Wrap a tool so every call is authorized before execution.

    This is the kit's native wrapper. If Microsoft Agent Governance Toolkit
    is installed, `adapters.agt.govern_with_agt` can apply that engine
    instead. The native path does not import AGT.
    """
    if plane is None:
        if policy is None or issuer is None:
            raise ValueError("provide either plane or both policy and issuer")
        active_plane = ControlPlane(policy_path=Path(policy), issuer=issuer)
    else:
        active_plane = plane
    if token is None and token_provider is None:
        raise ValueError("provide either token or token_provider")
    name = tool_name or getattr(tool, "__name__", "anonymous_tool")

    def handler(_claims: Any, arguments: dict[str, Any]) -> Any:
        return tool(**arguments)

    active_plane.register_tool(name, handler)
    return GovernedTool(
        name=name,
        plane=active_plane,
        token=token,
        token_provider=token_provider,
        approval_id=approval_id,
        wrapped=tool,
    )
