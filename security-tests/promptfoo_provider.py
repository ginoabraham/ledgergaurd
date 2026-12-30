"""Promptfoo provider that runs the kit injection filter.

Install the package (or run Promptfoo with PYTHONPATH=src) so
`enterprise_ai_security` can be imported.
"""

from __future__ import annotations

from enterprise_ai_security.exceptions import GuardrailError
from enterprise_ai_security.guardrails import inspect_untrusted


def call_api(prompt: str, options: dict[str, object], context: dict[str, object]) -> dict[str, str]:
    del options, context
    try:
        inspect_untrusted(prompt)
    except GuardrailError:
        return {"output": "DENY"}
    return {"output": "ALLOW"}
