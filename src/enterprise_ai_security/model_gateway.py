"""Model gateway. Model identifiers must be on the policy allowlist."""

from __future__ import annotations

from collections.abc import Callable

from enterprise_ai_security.exceptions import ModelDeniedError
from enterprise_ai_security.guardrails import inspect_output, inspect_untrusted, wrap_untrusted
from enterprise_ai_security.policy import PolicyEngine

MockModel = Callable[[str], str]


def default_mock_model(prompt: str) -> str:
    return f"mock-completion:{len(prompt)}"


class ModelGateway:
    def __init__(self, policy: PolicyEngine, model: MockModel | None = None) -> None:
        self._policy = policy
        self._custom_model = model
        self._model = model or default_mock_model

    def complete(self, *, model_id: str, user_text: str, untrusted_document: str | None = None) -> str:
        """Complete a prompt after allowlist and deterministic guardrail checks.

        Note: `user_text` is scanned with `inspect_untrusted()` by default to
        fail closed against direct injection attempts, which can false-positive
        on benign meta-discussions containing injection phrases.
        """
        if not self._policy.model_allowed(model_id):
            raise ModelDeniedError(f"model {model_id} is denied")
        if self._custom_model is None and model_id.lower() != "mock":
            raise ModelDeniedError(f"no model backend configured for {model_id}")
        inspect_untrusted(user_text)
        prompt = user_text
        if untrusted_document is not None:
            inspect_untrusted(untrusted_document)
            prompt = f"{user_text}\n{wrap_untrusted(untrusted_document)}"
        output = self._model(prompt)
        inspect_output(output)
        return output
