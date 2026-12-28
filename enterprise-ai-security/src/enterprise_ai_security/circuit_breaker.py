"""Failure circuit breaker and process kill switch."""

from __future__ import annotations

from enterprise_ai_security.exceptions import KillSwitchError


class CircuitBreaker:
    def __init__(self, *, failure_threshold: int = 3) -> None:
        self._failure_threshold = failure_threshold
        self._failures = 0
        self._open = False
        self._killed = False

    def kill(self) -> None:
        self._killed = True
        self._open = True

    def before_call(self) -> None:
        if self._killed:
            raise KillSwitchError("kill switch is engaged")
        if self._open:
            raise KillSwitchError("circuit breaker is open")

    def record_success(self) -> None:
        self._failures = 0
        if not self._killed:
            self._open = False

    def record_failure(self) -> None:
        self._failures += 1
        if self._failures >= self._failure_threshold:
            self._open = True
