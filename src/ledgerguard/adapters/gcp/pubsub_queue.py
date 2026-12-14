"""Google Cloud Pub/Sub queue adapter. Trace context travels in message attributes."""

from __future__ import annotations

import asyncio
import json
import os
import time
from typing import Any

from google.api_core.exceptions import AlreadyExists, NotFound
from google.cloud import pubsub_v1  # type: ignore[attr-defined]

from ledgerguard.config import Settings, get_settings
from ledgerguard.domain.models import QueueMessage
from ledgerguard.telemetry import inject_context, span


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

    async def depth(self, queue_name: str) -> int:
        # Pub/Sub does not expose backlog through the data plane; approximate with a non-destructive count is
        # impossible, so the adapter reports the number of messages currently held in flight by this process.
        return sum(1 for q, _ in self._inflight.values() if q == queue_name)

    async def health_check(self) -> bool:
        try:
            await asyncio.to_thread(lambda: list(self._publisher.list_topics(project=f"projects/{self.project}")))
            return True
        except Exception:  # noqa: BLE001
            return False
