"""Telemetry port."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class TelemetryPort(Protocol):
    @contextmanager
    def span(self, name: str, attributes: dict[str, Any] | None = None) -> Iterator[Any]: ...
    def inject_context(self) -> dict[str, str]: ...
    def extract_context(self, carrier: dict[str, str]) -> Any: ...
    def current_trace_id(self) -> str: ...
