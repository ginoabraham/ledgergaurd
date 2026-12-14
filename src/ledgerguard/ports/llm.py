"""LLM inference port."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from ledgerguard.domain.models import LLMResponse


@runtime_checkable
class LLMPort(Protocol):
    @property
    def model_name(self) -> str: ...
    @property
    def system_name(self) -> str: ...
    async def complete(
        self, *, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> LLMResponse: ...
    def estimate_cost_usd_micros(self, input_tokens: int, output_tokens: int) -> int: ...
