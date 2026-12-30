"""Failure circuit breaker and process kill switch."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

from enterprise_ai_security.exceptions import KillSwitchError


class CircuitBreaker:
    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        reset_seconds: int | float = 30,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if isinstance(failure_threshold, bool) or not isinstance(failure_threshold, int) or failure_threshold <= 0:
            raise ValueError("failure_threshold must be a positive integer")
        if isinstance(reset_seconds, bool) or not isinstance(reset_seconds, (int, float)) or reset_seconds <= 0:
            raise ValueError("reset_seconds must be positive")
        self._failure_threshold = failure_threshold
        self._reset_seconds = float(reset_seconds)
        self._clock: Callable[[], float] = time.monotonic if clock is None else clock
        self._lock = threading.Lock()
        self._failures = 0
        self._open = False
        self._opened_at = 0.0
        self._half_open = False
        self._probe_in_flight = False
        self._killed = False

    def kill(self) -> None:
        with self._lock:
            self._killed = True
            self._open = True
            self._half_open = False
            self._probe_in_flight = False

    def check(self) -> None:
        with self._lock:
            if self._killed:
                raise KillSwitchError("kill switch is engaged")
            if self._open:
                if self._half_open:
                    if self._probe_in_flight:
                        raise KillSwitchError("circuit breaker probe already in flight")
                    return
                if self._clock() - self._opened_at >= self._reset_seconds:
                    return
                raise KillSwitchError("circuit breaker is open")

    def before_call(self) -> None:
        with self._lock:
            if self._killed:
                raise KillSwitchError("kill switch is engaged")
            if self._open:
                if self._half_open:
                    if self._probe_in_flight:
                        raise KillSwitchError("circuit breaker probe already in flight")
                    self._probe_in_flight = True
                    return
                if self._clock() - self._opened_at >= self._reset_seconds:
                    self._half_open = True
                    self._probe_in_flight = True
                    return
                raise KillSwitchError("circuit breaker is open")

    def release_probe(self) -> None:
        with self._lock:
            if self._half_open and self._probe_in_flight:
                self._probe_in_flight = False

    def record_success(self) -> None:
        with self._lock:
            self._failures = 0
            self._probe_in_flight = False
            if not self._killed:
                self._open = False
                self._half_open = False

    def record_failure(self) -> None:
        with self._lock:
            self._failures += 1
            self._probe_in_flight = False
            if self._half_open or self._failures >= self._failure_threshold:
                self._open = True
                self._half_open = False
                self._opened_at = self._clock()
