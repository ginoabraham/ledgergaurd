"""Optional NVIDIA NeMo Guardrails adapter."""

from __future__ import annotations

from typing import Any

from enterprise_ai_security.exceptions import GuardrailError


def load_rails(config_path: str) -> Any:
    try:
        from nemoguardrails import LLMRails, RailsConfig
    except ImportError as exc:
        raise GuardrailError(
            "nemoguardrails is not installed. Install it separately under Apache-2.0, "
            "or use enterprise_ai_security.guardrails."
        ) from exc
    config = RailsConfig.from_path(config_path)
    return LLMRails(config)
