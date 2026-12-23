"""Amazon SQS message queue adapter with W3C trace context carried in MessageAttributes."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import boto3
from botocore.exceptions import ClientError

from ledgerguard.adapters.aws.s3_store import aws_client_kwargs
from ledgerguard.config import Settings, get_settings
from ledgerguard.domain.models import QueueMessage
from ledgerguard.telemetry import inject_context, span

DLQ_SUFFIX = "-dlq"


class SQSMessageQueue:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self._client = boto3.client("sqs", **aws_client_kwargs(self.settings))
        self._urls: dict[str, str] = {}
        self._dlq_name = self.settings.dlq_queue

    async def _url(self, queue_name: str) -> str:
        if queue_name not in self._urls:
            response = await asyncio.to_thread(self._client.get_queue_url, QueueName=queue_name)
            self._urls[queue_name] = str(response["QueueUrl"])
        return self._urls[queue_name]

    async def ensure_queue(self, queue_name: str) -> None:
        if queue_name in self._urls:
            return
        try:
            response = await asyncio.to_thread(
                self._client.create_queue,
                QueueName=queue_name,
                Attributes={"VisibilityTimeout": "30", "ReceiveMessageWaitTimeSeconds": "1"},
            )
            self._urls[queue_name] = str(response["QueueUrl"])
        except ClientError:
            await self._url(queue_name)

    async def queue_exists(self, queue_name: str) -> bool:
        try:
            await self._url(queue_name)
            return True
        except ClientError:
            return False

    async def publish(self, queue_name: str, payload: dict[str, Any], dedup_id: str) -> str:
        url = await self._url(queue_name)
        attributes: dict[str, Any] = {
            "dedup_id": {"DataType": "String", "StringValue": dedup_id},
        }
        for key, value in inject_context().items():
            attributes[key] = {"DataType": "String", "StringValue": value}
        with span("sqs.send_message", {"messaging.system": "aws_sqs", "messaging.destination": queue_name}):
            response = await asyncio.to_thread(
                self._client.send_message,
                QueueUrl=url,
                MessageBody=json.dumps(payload),
                MessageAttributes=attributes,
            )
        return str(response["MessageId"])

    def _to_message(self, queue_name: str, raw: dict[str, Any]) -> QueueMessage:
        attrs = {k: str(v.get("StringValue", "")) for k, v in raw.get("MessageAttributes", {}).items()}
        return QueueMessage(
            message_id=str(raw["MessageId"]),
            receipt_handle=str(raw["ReceiptHandle"]),
            queue_name=queue_name,
            payload=json.loads(raw["Body"]),
            attributes=attrs,
            receive_count=int(raw.get("Attributes", {}).get("ApproximateReceiveCount", "1")),
        )

    async def receive(self, queue_name: str, max_messages: int = 5, wait_seconds: int = 2) -> list[QueueMessage]:
        url = await self._url(queue_name)
        with span("sqs.receive_message", {"messaging.system": "aws_sqs", "messaging.destination": queue_name}):
            response = await asyncio.to_thread(
                self._client.receive_message,
                QueueUrl=url,
                MaxNumberOfMessages=max(1, min(max_messages, 10)),
                WaitTimeSeconds=max(0, min(wait_seconds, 20)),
                MessageAttributeNames=["All"],
                AttributeNames=["ApproximateReceiveCount"],
            )
        return [self._to_message(queue_name, raw) for raw in response.get("Messages", [])]

    async def ack(self, queue_name: str, receipt_handle: str) -> None:
        url = await self._url(queue_name)
        await asyncio.to_thread(self._client.delete_message, QueueUrl=url, ReceiptHandle=receipt_handle)

    async def nack_or_dlq(self, queue_name: str, receipt_handle: str, reason: str) -> None:
        # Receipt handles do not carry the body, so callers that need DLQ routing use `dead_letter`.
        url = await self._url(queue_name)
        await asyncio.to_thread(
            self._client.change_message_visibility, QueueUrl=url, ReceiptHandle=receipt_handle, VisibilityTimeout=0
        )

    async def dead_letter(self, message: QueueMessage, reason: str) -> None:
        await self.ensure_queue(self._dlq_name)
        url = await self._url(self._dlq_name)
        await asyncio.to_thread(
            self._client.send_message,
            QueueUrl=url,
            MessageBody=json.dumps(message.payload),
            MessageAttributes={
                "dedup_id": {
                    "DataType": "String",
                    "StringValue": message.attributes.get("dedup_id", message.message_id),
                },
                "error_reason": {"DataType": "String", "StringValue": reason[:250]},
                "source_queue": {"DataType": "String", "StringValue": message.queue_name},
                "receive_count": {"DataType": "String", "StringValue": str(message.receive_count)},
            },
        )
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
        url = await self._url(queue_name)
        response = await asyncio.to_thread(
            self._client.get_queue_attributes, QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"]
        )
        return int(response.get("Attributes", {}).get("ApproximateNumberOfMessages", "0"))

    async def health_check(self) -> bool:
        try:
            await asyncio.to_thread(self._client.list_queues)
            return True
        except Exception:  # noqa: BLE001
            return False
