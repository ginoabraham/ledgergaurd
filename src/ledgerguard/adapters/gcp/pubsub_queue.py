"""Google Cloud Pub/Sub queue adapter. Trace context travels in message attributes."""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from typing import Any

from google.api_core.exceptions import AlreadyExists, NotFound
from google.cloud import pubsub_v1  # type: ignore[attr-defined]

from ledgerguard.config import Settings, get_settings
from ledgerguard.domain.models import QueueMessage
from ledgerguard.telemetry import get_logger, inject_context, span

log = get_logger("ledgerguard.pubsub")
_QUEUE_NAME = re.compile(r"[A-Za-z0-9_.-]{1,255}")


def latest_undelivered_count(series: Any) -> int | None:
    """Newest int64 gauge point from a Cloud Monitoring time-series page, or None when it is empty."""
    best_ns = -1
    best: int | None = None
    for item in series:
        for point in getattr(item, "points", None) or []:
            end = getattr(getattr(point, "interval", None), "end_time", None)
            seconds = int(getattr(end, "seconds", 0) or 0)
            nanos = int(getattr(end, "nanos", 0) or 0)
            stamp = seconds * 1_000_000_000 + nanos
            value = getattr(point, "value", None)
            raw = getattr(value, "int64_value", None)
            if raw is None:
                raw = getattr(value, "double_value", None)
            if raw is None or stamp < best_ns:
                continue
            best_ns = stamp
            best = int(raw)
    return best


class PubSubMessageQueue:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        if self.settings.emulator_mode:
            os.environ.setdefault("PUBSUB_EMULATOR_HOST", self.settings.pubsub_emulator_host)
        self._publisher = pubsub_v1.PublisherClient()
        self._subscriber = pubsub_v1.SubscriberClient()
        self.project = self.settings.gcp_project_id
        self._known: set[str] = set()
        self._inflight: dict[str, tuple[str, QueueMessage]] = {}
        self._recent: dict[str, float] = {}
        self._monitoring_client: Any = None

    def _topic(self, queue_name: str) -> str:
        return str(self._publisher.topic_path(self.project, queue_name))

    def _subscription(self, queue_name: str) -> str:
        return str(self._subscriber.subscription_path(self.project, f"{queue_name}-sub"))

    async def ensure_queue(self, queue_name: str) -> None:
        if queue_name in self._known:
            return
        topic = self._topic(queue_name)
        try:
            await asyncio.to_thread(self._publisher.create_topic, name=topic)
        except AlreadyExists:
            pass
        try:
            await asyncio.to_thread(
                self._subscriber.create_subscription,
                name=self._subscription(queue_name),
                topic=topic,
                ack_deadline_seconds=60,
            )
        except AlreadyExists:
            pass
        self._known.add(queue_name)

    async def queue_exists(self, queue_name: str) -> bool:
        try:
            await asyncio.to_thread(self._publisher.get_topic, topic=self._topic(queue_name))
            await asyncio.to_thread(self._subscriber.get_subscription, subscription=self._subscription(queue_name))
            return True
        except NotFound:
            return False

    async def publish(self, queue_name: str, payload: dict[str, Any], dedup_id: str) -> str:
        await self.ensure_queue(queue_name)
        attributes = {**inject_context(), "dedup_id": dedup_id}
        with span("pubsub.publish", {"messaging.system": "gcp_pubsub", "messaging.destination": queue_name}):
            future = self._publisher.publish(self._topic(queue_name), json.dumps(payload).encode(), **attributes)
            message_id: str = await asyncio.to_thread(future.result, 10)
        return message_id

    async def receive(self, queue_name: str, max_messages: int = 5, wait_seconds: int = 2) -> list[QueueMessage]:
        await self.ensure_queue(queue_name)
        deadline = time.monotonic() + max(0, wait_seconds)
        collected: list[QueueMessage] = []
        with span("pubsub.pull", {"messaging.system": "gcp_pubsub", "messaging.destination": queue_name}):
            while True:
                try:
                    response = await asyncio.to_thread(
                        self._subscriber.pull,
                        subscription=self._subscription(queue_name),
                        max_messages=max_messages,
                        timeout=max(1, wait_seconds) if wait_seconds else 1,
                    )
                except Exception:  # noqa: BLE001 - DeadlineExceeded means no messages
                    response = None
                if response is not None:
                    for received in response.received_messages:
                        attrs = {str(k): str(v) for k, v in received.message.attributes.items()}
                        message = QueueMessage(
                            message_id=str(received.message.message_id),
                            receipt_handle=str(received.ack_id),
                            queue_name=queue_name,
                            payload=json.loads(received.message.data.decode()),
                            attributes=attrs,
                            receive_count=int(getattr(received, "delivery_attempt", 0) or 1),
                        )
                        self._inflight[message.receipt_handle] = (queue_name, message)
                        collected.append(message)
                if collected or time.monotonic() >= deadline:
                    extra = collected[max_messages:]
                    for message in extra:
                        self._inflight.pop(message.receipt_handle, None)
                        await self.nack_or_dlq(queue_name, message.receipt_handle, "receive batch limit")
                    return collected[:max_messages]
                await asyncio.sleep(0.2)

    async def ack(self, queue_name: str, receipt_handle: str) -> None:
        self._inflight.pop(receipt_handle, None)
        await asyncio.to_thread(
            self._subscriber.acknowledge, subscription=self._subscription(queue_name), ack_ids=[receipt_handle]
        )

    async def nack_or_dlq(self, queue_name: str, receipt_handle: str, reason: str) -> None:
        await asyncio.to_thread(
            self._subscriber.modify_ack_deadline,
            subscription=self._subscription(queue_name),
            ack_ids=[receipt_handle],
            ack_deadline_seconds=0,
        )

    async def dead_letter(self, message: QueueMessage, reason: str) -> None:
        await self.ensure_queue(self.settings.dlq_queue)
        future = self._publisher.publish(
            self._topic(self.settings.dlq_queue),
            json.dumps(message.payload).encode(),
            dedup_id=message.attributes.get("dedup_id", message.message_id),
            error_reason=reason[:250],
            source_queue=message.queue_name,
        )
        await asyncio.to_thread(future.result, 10)
        await self.ack(message.queue_name, message.receipt_handle)

    async def requeue(self, queue_name: str, message: QueueMessage) -> None:
        await self.publish(queue_name, message.payload, message.attributes.get("dedup_id", message.message_id))
        await self.ack(queue_name, message.receipt_handle)

    async def drain(self, queue_name: str, max_messages: int = 100) -> list[QueueMessage]:
        drained: list[QueueMessage] = []
        while len(drained) < max_messages:
            batch = await self.receive(queue_name, max_messages=10, wait_seconds=0)
            if not batch:
                break
            drained.extend(batch)
        return drained

    def _inflight_depth(self, queue_name: str) -> int:
        return sum(1 for queue, _message in self._inflight.values() if queue == queue_name)

    def _read_undelivered(self, queue_name: str) -> int | None:
        """Read num_undelivered_messages. None means the metric returned no points."""
        if not _QUEUE_NAME.fullmatch(queue_name):
            raise ValueError(f"refusing to query monitoring for queue name {queue_name!r}")
        from google.cloud import monitoring_v3

        client = self._monitoring_client or monitoring_v3.MetricServiceClient()
        now = int(time.time())
        interval = monitoring_v3.TimeInterval({"end_time": {"seconds": now}, "start_time": {"seconds": now - 300}})
        series = client.list_time_series(
            request={
                "name": f"projects/{self.project}",
                "filter": (
                    'metric.type = "pubsub.googleapis.com/subscription/num_undelivered_messages" '
                    f'AND resource.labels.subscription_id = "{queue_name}-sub"'
                ),
                "interval": interval,
                "view": monitoring_v3.ListTimeSeriesRequest.TimeSeriesView.FULL,
            }
        )
        return latest_undelivered_count(series)

    async def depth(self, queue_name: str) -> int:
        """Backlog size. Cloud Monitoring when it is available, otherwise messages held in this process.

        The Pub/Sub emulator has no Monitoring API, so emulator mode uses the in-flight count. A monitoring
        error falls back the same way instead of failing the gauge.
        """
        if self.settings.emulator_mode:
            return self._inflight_depth(queue_name)
        try:
            undelivered = await asyncio.to_thread(self._read_undelivered, queue_name)
        except Exception as exc:  # noqa: BLE001 - monitoring is optional for the depth gauge
            log.warning("pubsub_monitoring_depth_failed", queue=queue_name, error=str(exc))
            return self._inflight_depth(queue_name)
        if undelivered is None:
            return 0
        return undelivered

    async def health_check(self) -> bool:
        try:
            await asyncio.to_thread(lambda: list(self._publisher.list_topics(project=f"projects/{self.project}")))
            return True
        except Exception:  # noqa: BLE001
            return False
