"""Hash-chained audit log for policy decisions and execution outcomes."""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


@dataclass
class AuditEvent:
    event_id: str
    timestamp_unix: int
    action: str
    decision: str
    actor: str
    tenant_id: str
    details: dict[str, Any]
    prev_hash: str
    event_hash: str


@dataclass
class AuditLog:
    """Append-only chain. Each event commits to the previous hash."""

    _events: list[AuditEvent] = field(default_factory=list)

    def append(
        self,
        *,
        action: str,
        decision: str,
        actor: str,
        tenant_id: str,
        details: dict[str, Any],
    ) -> AuditEvent:
        prev_hash = self._events[-1].event_hash if self._events else "0" * 64
        event_id = str(uuid.uuid4())
        timestamp_unix = int(time.time())
        body = {
            "event_id": event_id,
            "timestamp_unix": timestamp_unix,
            "action": action,
            "decision": decision,
            "actor": actor,
            "tenant_id": tenant_id,
            "details": details,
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
            details=details,
            prev_hash=prev_hash,
            event_hash=event_hash,
        )
        self._events.append(event)
        return event

    def events(self) -> tuple[AuditEvent, ...]:
        return tuple(self._events)

    def verify_chain(self) -> bool:
        prev_hash = "0" * 64
        for event in self._events:
            body = {
                "event_id": event.event_id,
                "timestamp_unix": event.timestamp_unix,
                "action": event.action,
                "decision": event.decision,
                "actor": event.actor,
                "tenant_id": event.tenant_id,
                "details": event.details,
                "prev_hash": prev_hash,
            }
            expected = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
            if event.prev_hash != prev_hash or event.event_hash != expected:
                return False
            prev_hash = event.event_hash
        return True
