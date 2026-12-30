"""Optional Microsoft Agent Governance Toolkit adapter."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from enterprise_ai_security.exceptions import PolicyDeniedError


def govern_with_agt(tool: Callable[..., Any], policy: str) -> Callable[..., Any]:
    try:
        from agentmesh.governance import govern
    except ImportError as exc:
        raise PolicyDeniedError(
            "agent-governance-toolkit is not installed. "
            "Install it separately under its MIT license, or use enterprise_ai_security.govern."
        ) from exc
    governed = govern(tool, policy=policy)
    return governed  # type: ignore[no-any-return]
