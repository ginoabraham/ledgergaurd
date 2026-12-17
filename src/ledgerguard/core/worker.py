"""Cloud-agnostic queue consumer with graceful shutdown and DLQ routing."""

from __future__ import annotations

import asyncio
import json
import signal
from typing import Any

from ledgerguard.adapters.factory import AdapterBundle
from ledgerguard.config import Settings, get_settings
from ledgerguard.core.agent import ReconciliationEngine
from ledgerguard.core.checkpointer import RuntimeStore
from ledgerguard.domain.exceptions import LedgerGuardError
from ledgerguard.domain.models import InvoiceDocument, QueueMessage
from ledgerguard.ports.storage import ObjectStorePort
from ledgerguard.telemetry import (
    DLQ_MESSAGES,
    QUEUE_CONSUMED,
    QUEUE_DEPTH,
    QUEUE_DURATION,
    WORKER_SATURATION,
    attach_context,
    detach_context,
    get_logger,
    span,
)

log = get_logger("ledgerguard.worker")


async def load_invoice(object_store: ObjectStorePort, settings: Settings, payload: dict[str, Any]) -> InvoiceDocument:
    if "invoice" in payload:
        return InvoiceDocument(**payload["invoice"])
    key = str(payload.get("key") or f"invoices/{payload['invoice_id']}.json")
    bucket = str(payload.get("bucket") or settings.invoices_bucket)
    raw = await object_store.get_bytes(bucket, key)
    return InvoiceDocument(**json.loads(raw))


class Worker:
    def __init__(
        self,
        *,
        adapters: AdapterBundle,
        engine: ReconciliationEngine,
        store: RuntimeStore,
        settings: Settings | None = None,
    ) -> None:
        self.adapters = adapters
        self.engine = engine
        self.store = store
        self.settings = settings or get_settings()
        self.stopping = asyncio.Event()
        self.inflight = 0
        self._attempts: dict[str, int] = {}

    def install_signal_handlers(self) -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, self.request_stop)
            except (NotImplementedError, RuntimeError):
                pass

    def request_stop(self) -> None:
        log.info("worker_shutdown_requested")
        self.stopping.set()

    async def handle_message(self, message: QueueMessage) -> dict[str, Any] | None:
        token = attach_context(message.attributes)
        dedup_id = message.attributes.get("dedup_id", message.message_id)
        self.inflight += 1
        WORKER_SATURATION.set(self.inflight)
        start = asyncio.get_running_loop().time()
        try:
            with span("worker.handle_message", {"messaging.message.id": message.message_id}):
                if self.store.message_processed(dedup_id):
                    await self.adapters.queue.ack(message.queue_name, message.receipt_handle)
                    QUEUE_CONSUMED.labels(queue=message.queue_name, outcome="duplicate_skipped").inc()
                    return None
                if message.payload.get("poison") is True:
                    raise RuntimeError("poison message")
                invoice = await load_invoice(self.adapters.object_store, self.settings, message.payload)
                result = await self.engine.process_invoice(invoice, run_id=message.payload.get("run_id"))
                self.store.mark_message_processed(dedup_id, str(result["run_id"]))
                await self.adapters.queue.ack(message.queue_name, message.receipt_handle)
                QUEUE_CONSUMED.labels(queue=message.queue_name, outcome="ok").inc()
                return result
        except (LedgerGuardError, RuntimeError, ValueError, KeyError, OSError) as exc:
            attempts = self._attempts.get(dedup_id, 0) + 1
            self._attempts[dedup_id] = attempts
            QUEUE_CONSUMED.labels(queue=message.queue_name, outcome="error").inc()
            log.error("message_failed", error=str(exc), attempts=attempts, dedup_id=dedup_id)
            if attempts >= self.settings.max_receive_attempts or message.payload.get("poison") is True:
                dead_letter = getattr(self.adapters.queue, "dead_letter", None)
                if dead_letter is not None:
                    await dead_letter(message, f"{type(exc).__name__}: {exc}")
                else:
                    await self.adapters.queue.nack_or_dlq(message.queue_name, message.receipt_handle, str(exc))
                DLQ_MESSAGES.inc()
                self._attempts.pop(dedup_id, None)
            else:
                await self.adapters.queue.nack_or_dlq(message.queue_name, message.receipt_handle, str(exc))
            return None
        finally:
            QUEUE_DURATION.labels(queue=message.queue_name).observe(asyncio.get_running_loop().time() - start)
            self.inflight -= 1
            WORKER_SATURATION.set(self.inflight)
            detach_context(token)

    async def poll_once(self, max_messages: int = 5, wait_seconds: int | None = None) -> list[dict[str, Any]]:
        wait = self.settings.worker_poll_wait_seconds if wait_seconds is None else wait_seconds
        try:
            QUEUE_DEPTH.labels(queue=self.settings.jobs_queue).set(
                await self.adapters.queue.depth(self.settings.jobs_queue)
            )
            QUEUE_DEPTH.labels(queue=self.settings.dlq_queue).set(
                await self.adapters.queue.depth(self.settings.dlq_queue)
            )
        except Exception as exc:  # noqa: BLE001 - depth is best-effort telemetry
            log.debug("queue_depth_unavailable", error=str(exc))
        messages = await self.adapters.queue.receive(
            self.settings.jobs_queue, max_messages=max_messages, wait_seconds=wait
        )
        results: list[dict[str, Any]] = []
        for message in messages:
            if self.stopping.is_set():
                await self.adapters.queue.nack_or_dlq(
                    message.queue_name, message.receipt_handle, "worker shutting down"
                )
                continue
            result = await self.handle_message(message)
            if result is not None:
                results.append(result)
        return results

    async def drain(self, *, idle_rounds: int = 2, max_messages: int = 1000) -> list[dict[str, Any]]:
        """Process until the queue stays empty for `idle_rounds` consecutive polls."""
        results: list[dict[str, Any]] = []
        idle = 0
        processed = 0
        while idle < idle_rounds and processed < max_messages and not self.stopping.is_set():
            batch = await self.poll_once(max_messages=10, wait_seconds=1)
            if batch:
                idle = 0
                results.extend(batch)
                processed += len(batch)
            else:
                idle += 1
        return results

    async def run_forever(self) -> None:
        self.install_signal_handlers()
        log.info("worker_started", provider=self.settings.cloud_provider)
        while not self.stopping.is_set():
            await self.poll_once()
        # Graceful shutdown: finish in-flight work (single-threaded loop) and release nothing unacked.
        while self.inflight:  # noqa: ASYNC110 - shutdown drain; inflight is cleared by handle_message
            await asyncio.sleep(0.05)
        log.info("worker_stopped")


async def run_worker() -> None:
    from prometheus_client import start_http_server

    from ledgerguard.adapters.factory import build_adapters, prepare_resources
    from ledgerguard.core.erp import ERPStore
    from ledgerguard.core.policy_registry import load_policy, load_prompt
    from ledgerguard.telemetry import configure_logging, configure_tracing

    settings = get_settings()
    configure_logging(settings)
    configure_tracing(settings)
    adapters = build_adapters(settings)
    await prepare_resources(adapters, settings)
    store = RuntimeStore(settings=settings)
    erp = ERPStore(settings=settings)
    engine = ReconciliationEngine(
        adapters=adapters,
        store=store,
        erp=erp,
        settings=settings,
        prompt=load_prompt(settings),
        policy=load_policy(settings),
    )
    await engine.configure_secrets()
    await adapters.ledger.ensure_accounts()
    start_http_server(settings.metrics_port_worker)
    worker = Worker(adapters=adapters, engine=engine, store=store, settings=settings)
    await worker.run_forever()


def main() -> None:
    asyncio.run(run_worker())


if __name__ == "__main__":
    main()
