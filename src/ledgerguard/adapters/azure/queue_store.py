"""Azure Queue Storage adapter. Trace context travels in the message metadata envelope."""

from __future__ import annotations

import asyncio
import base64
import json
import time
from typing import Any

from azure.core.exceptions import ResourceExistsError, ResourceNotFoundError
from azure.storage.queue import QueueServiceClient

from ledgerguard.adapters.azure.blob_store import settings_emulator
from ledgerguard.config import Settings, get_settings
from ledgerguard.domain.models import QueueMessage
from ledgerguard.telemetry import inject_context, span


class AzureQueueMessageQueue:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        conn = (
            self.settings.azurite_connection_string
            if settings_emulator(self.settings)
            else self.settings.azure_storage_connection_string
        )
        self._service = QueueServiceClient.from_connection_string(conn)
        self._known: set[str] = set()
        self._inflight: dict[str, tuple[str, str, QueueMessage]] = {}

    def _queue(self, queue_name: str) -> Any:
        return self._service.get_queue_client(queue_name)

    async def ensure_queue(self, queue_name: str) -> None:
        if queue_name in self._known:
            return
        try:
            await asyncio.to_thread(self._queue(queue_name).create_queue)
        except ResourceExistsError:
            pass
        self._known.add(queue_name)

    async def queue_exists(self, queue_name: str) -> bool:
        try:
            await asyncio.to_thread(self._queue(queue_name).get_queue_properties)
            return True
        except ResourceNotFoundError:
            return False

    @staticmethod
    def _encode(envelope: dict[str, Any]) -> str:
        return base64.b64encode(json.dumps(envelope).encode()).decode()

    @staticmethod
    def _decode(content: str) -> dict[str, Any]:
        try:
            decoded: dict[str, Any] = json.loads(base64.b64decode(content).decode())
            return decoded
        except Exception:  # noqa: BLE001 - tolerate raw JSON payloads
            parsed: dict[str, Any] = json.loads(content)
            return parsed

    async def publish(self, queue_name: str, payload: dict[str, Any], dedup_id: str) -> str:
        await self.ensure_queue(queue_name)
        envelope = {
            "payload": payload,
            "attributes": {**inject_context(), "dedup_id": dedup_id},
            "sent_at": time.time(),
        }
        with span("azure.queue.send", {"messaging.system": "azure_queue", "messaging.destination": queue_name}):
            receipt = await asyncio.to_thread(self._queue(queue_name).send_message, self._encode(envelope))
        return str(receipt.id)

    async def receive(self, queue_name: str, max_messages: int = 5, wait_seconds: int = 2) -> list[QueueMessage]:
        await self.ensure_queue(queue_name)
        deadline = time.monotonic() + max(0, wait_seconds)
        messages: list[QueueMessage] = []
        with span("azure.queue.receive", {"messaging.system": "azure_queue", "messaging.destination": queue_name}):
            while True:
                # Consume one page only. Materializing the pager would dequeue later pages
                # that this call cannot return, leaving them invisible until the timeout.
                page_size = max(1, min(int(max_messages), 32))

                def _one_page(size: int = page_size) -> list[Any]:
                    pages = (
                        self._queue(queue_name)
                        .receive_messages(messages_per_page=size, visibility_timeout=60)
                        .by_page()
                    )
                    return list(next(pages, []))

                raw = await asyncio.to_thread(_one_page)
                for item in raw[:max_messages]:
                    envelope = self._decode(item.content)
                    handle = f"{item.id}:{item.pop_receipt}"
                    message = QueueMessage(
                        message_id=str(item.id),
                        receipt_handle=handle,
                        queue_name=queue_name,
                        payload=dict(envelope.get("payload", envelope)),
                        attributes={str(k): str(v) for k, v in dict(envelope.get("attributes", {})).items()},
                        receive_count=int(item.dequeue_count or 1),
                    )
                    self._inflight[handle] = (str(item.id), str(item.pop_receipt), message)
                    messages.append(message)
                if messages or time.monotonic() >= deadline:
                    return messages
                await asyncio.sleep(0.25)

    async def ack(self, queue_name: str, receipt_handle: str) -> None:
        entry = self._inflight.pop(receipt_handle, None)
        if entry is None:
            return
        message_id, pop_receipt, _ = entry
        await asyncio.to_thread(self._queue(queue_name).delete_message, message_id, pop_receipt)

    async def nack_or_dlq(self, queue_name: str, receipt_handle: str, reason: str) -> None:
        entry = self._inflight.get(receipt_handle)
        if entry is None:
            return
        message_id, pop_receipt, _ = entry
        await asyncio.to_thread(self._queue(queue_name).update_message, message_id, pop_receipt, visibility_timeout=0)

    async def dead_letter(self, message: QueueMessage, reason: str) -> None:
        await self.ensure_queue(self.settings.dlq_queue)
        envelope = {
            "payload": message.payload,
            "attributes": {**message.attributes, "error_reason": reason[:250], "source_queue": message.queue_name},
        }
        await asyncio.to_thread(self._queue(self.settings.dlq_queue).send_message, self._encode(envelope))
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
        await self.ensure_queue(queue_name)
        props = await asyncio.to_thread(self._queue(queue_name).get_queue_properties)
        return int(props.approximate_message_count or 0)

    async def health_check(self) -> bool:
        try:
            await asyncio.to_thread(lambda: list(self._service.list_queues(results_per_page=1)))
            return True
        except Exception:  # noqa: BLE001
            return False
