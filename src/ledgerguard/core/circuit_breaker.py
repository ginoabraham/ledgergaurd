"""LLM circuit breaker: opens after consecutive transient failures and degrades to human review."""

from __future__ import annotations

import time
from collections.abc import Callable
from enum import StrEnum
from typing import Any

from ledgerguard.domain.exceptions import CircuitOpenError, LLMTransientError
from ledgerguard.domain.models import LLMResponse
from ledgerguard.ports.llm import LLMPort
from ledgerguard.telemetry import CIRCUIT_STATE, get_logger

log = get_logger("ledgerguard.circuit")


class CircuitState(StrEnum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class CircuitBreaker:
    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        cooldown_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        self.clock = clock
        self.state = CircuitState.CLOSED
        self.consecutive_failures = 0
        self.opened_at = 0.0

    def _refresh(self) -> None:
        if self.state == CircuitState.OPEN and self.clock() - self.opened_at >= self.cooldown_seconds:
            self.state = CircuitState.HALF_OPEN
            log.info("circuit_half_open")
        CIRCUIT_STATE.set(1 if self.state == CircuitState.OPEN else 0)

    def allow(self) -> bool:
        self._refresh()
        return self.state != CircuitState.OPEN

    def record_success(self) -> None:
        self.consecutive_failures = 0
        if self.state != CircuitState.CLOSED:
            log.info("circuit_closed")
        self.state = CircuitState.CLOSED
        CIRCUIT_STATE.set(0)

    def record_failure(self) -> None:
        self.consecutive_failures += 1
        if self.state == CircuitState.HALF_OPEN or self.consecutive_failures >= self.failure_threshold:
            self.state = CircuitState.OPEN
            self.opened_at = self.clock()
            CIRCUIT_STATE.set(1)
            log.warning("circuit_opened", failures=self.consecutive_failures)


class ResilientLLM:
    """LLMPort wrapper applying the circuit breaker to every invocation."""

    def __init__(self, inner: LLMPort, breaker: CircuitBreaker | None = None) -> None:
        self.inner = inner
        self.breaker = breaker or CircuitBreaker()

    @property
    def model_name(self) -> str:
        return self.inner.model_name

    @property
    def system_name(self) -> str:
        return self.inner.system_name

    def estimate_cost_usd_micros(self, input_tokens: int, output_tokens: int) -> int:
        return self.inner.estimate_cost_usd_micros(input_tokens, output_tokens)

    async def complete(
        self, *, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> LLMResponse:
        if not self.breaker.allow():
            raise CircuitOpenError("LLM circuit is open; degrading to human review")
        try:
            response = await self.inner.complete(system=system, messages=messages, tools=tools)
        except LLMTransientError as exc:
            if exc.status_code == 429 or exc.status_code >= 500:
                self.breaker.record_failure()
            raise
        self.breaker.record_success()
        return response
