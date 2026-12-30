"""Hash-chained audit log for policy decisions and execution outcomes."""

from __future__ import annotations

import copy
import hashlib
import json
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(val) for key, val in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return tuple(sorted((_freeze(item) for item in value), key=repr))
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(val) for key, val in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(_thaw(payload), sort_keys=True, separators=(",", ":"), default=str)


@dataclass(frozen=True)
class AuditEvent:
    event_id: str
    timestamp_unix: int
    action: str
    decision: str
    actor: str
    tenant_id: str
    subject: str
    spiffe_id: str
    run_id: str
    details: Mapping[str, Any]
    prev_hash: str
    event_hash: str


@dataclass
class AuditLog:
    """Append-only chain. Each event commits to the previous hash."""

    _events: list[AuditEvent] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _clock: Callable[[], float] = field(default=time.time, repr=False)

    def append(
        self,
        *,
        action: str,
        decision: str,
        actor: str,
        tenant_id: str,
        details: dict[str, Any],
        subject: str = "",
        spiffe_id: str = "",
        run_id: str = "",
    ) -> AuditEvent:
        frozen_details = _freeze(copy.deepcopy(details))
        with self._lock:
            prev_hash = self._events[-1].event_hash if self._events else "0" * 64
            event_id = str(uuid.uuid4())
            timestamp_unix = int(self._clock())
            body = {
                "event_id": event_id,
                "timestamp_unix": timestamp_unix,
                "action": action,
                "decision": decision,
                "actor": actor,
                "tenant_id": tenant_id,
                "subject": subject,
                "spiffe_id": spiffe_id,
                "run_id": run_id,
                "details": frozen_details,
                "prev_hash": prev_hash,
            }
            event_hash = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
            event = AuditEvent(
                event_id=event_id,
                timestamp_unix=timestamp_unix,
                action=action,
                decision=decision,
                actor=actor,
                tenant_id=tenant_id,
                subject=subject,
                spiffe_id=spiffe_id,
                run_id=run_id,
                details=frozen_details,
                prev_hash=prev_hash,
                event_hash=event_hash,
            )
            self._events.append(event)
            return event

    def events(self) -> tuple[AuditEvent, ...]:
        with self._lock:
            return tuple(self._events)

    def verify_chain(self) -> bool:
        with self._lock:
            prev_hash = "0" * 64
            for event in self._events:
                body = {
                    "event_id": event.event_id,
                    "timestamp_unix": event.timestamp_unix,
                    "action": event.action,
                    "decision": event.decision,
                    "actor": event.actor,
                    "tenant_id": event.tenant_id,
                    "subject": event.subject,
                    "spiffe_id": event.spiffe_id,
                    "run_id": event.run_id,
                    "details": event.details,
                    "prev_hash": prev_hash,
                }
                expected = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
                if event.prev_hash != prev_hash or event.event_hash != expected:
                    return False
                prev_hash = event.event_hash
            return True
