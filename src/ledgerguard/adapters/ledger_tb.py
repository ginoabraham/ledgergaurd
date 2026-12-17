"""TigerBeetle ledger adapter: LINKED batches, two-phase PENDING/POST/VOID, 128-bit idempotent ids."""

from __future__ import annotations

import asyncio
import socket
import time
from typing import Any

import tigerbeetle as tb

from ledgerguard.config import Settings, get_settings
from ledgerguard.domain.exceptions import LedgerError, LedgerUnavailableError
from ledgerguard.domain.models import CHART_OF_ACCOUNTS, LedgerLeg, TransferReceipt
from ledgerguard.telemetry import IDEMPOTENT_REPLAYS, TB_COMMITS, TB_LATENCY, get_logger, span

log = get_logger("ledgerguard.ledger")

LEDGER_CODE_JOURNAL = 1
_OK = {tb.CreateTransferStatus.CREATED, tb.CreateTransferStatus.EXISTS}
_RELEASED_HOLD_ERRORS = (
    "pending_transfer_expired",
    "pending_transfer_already_voided",
    "pending_transfer_not_pending",
    "pending_transfer_not_found",
)


def pending_transfer_expired(timestamp_ns: int, timeout_seconds: int, *, now_ns: int | None = None) -> bool:
    """True when a pending transfer's timeout has elapsed.

    TigerBeetle stores `timeout` in seconds and `timestamp` in nanoseconds. A timeout of zero never expires.
    """
    if timeout_seconds <= 0 or timestamp_ns <= 0:
        return False
    now = time.time_ns() if now_ns is None else now_ns
    return now >= timestamp_ns + int(timeout_seconds) * 1_000_000_000


def hold_already_released(exc: BaseException) -> bool:
    """True when voiding failed because the cluster already released the pending hold."""
    text = str(exc).lower()
    return any(code in text for code in _RELEASED_HOLD_ERRORS)


def _status_name(status: Any) -> str:
    return str(getattr(status, "name", status))


class TigerBeetleLedger:
    """LedgerPort implementation backed by a TigerBeetle cluster."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self._client: tb.ClientAsync | None = None
        self._lock = asyncio.Lock()

    async def _get_client(self) -> tb.ClientAsync:
        if self._client is None:
            async with self._lock:
                if self._client is None:
                    addresses = self.settings.tigerbeetle_addresses.replace("127.0.0.1:", "").replace("localhost:", "")
                    self._client = tb.ClientAsync(
                        cluster_id=self.settings.tigerbeetle_cluster_id, replica_addresses=addresses
                    )
        return self._client

    async def _create_transfers(self, transfers: list[tb.Transfer], operation: str) -> list[Any]:
        client = await self._get_client()
        start = time.perf_counter()
        with span("tigerbeetle.create_transfers", {"db.system": "tigerbeetle", "ledger.operation": operation}):
            try:
                results = await asyncio.wait_for(client.create_transfers(transfers), timeout=5.0)
            except (TimeoutError, tb.ClientClosedError, tb.ClientEvictedError) as exc:
                TB_COMMITS.labels(operation=operation, outcome="unavailable").inc()
                raise LedgerUnavailableError(f"TigerBeetle unavailable during {operation}: {exc}") from exc
            finally:
                TB_LATENCY.labels(operation=operation).observe(time.perf_counter() - start)
        for result in results:
            if result.status == tb.CreateTransferStatus.EXISTS:
                IDEMPOTENT_REPLAYS.inc()
                log.info("ledger_idempotent_replay", operation=operation, status="exists")
        failures = [r for r in results if r.status not in _OK]
        if failures:
            TB_COMMITS.labels(operation=operation, outcome="error").inc()
            raise LedgerError(
                "TigerBeetle rejected transfer batch: "
                + ", ".join(f"#{i}:{_status_name(r.status)}" for i, r in enumerate(results) if r.status not in _OK),
                retryable=False,
            )
        TB_COMMITS.labels(operation=operation, outcome="ok").inc()
        return list(results)

    async def ensure_accounts(self) -> None:
        client = await self._get_client()
        accounts = [
            tb.Account(id=code, ledger=self.settings.ledger_id, code=code, flags=tb.AccountFlags.HISTORY)
            for code in CHART_OF_ACCOUNTS
        ]
        with span("tigerbeetle.create_accounts", {"db.system": "tigerbeetle"}):
            results = await asyncio.wait_for(client.create_accounts(accounts), timeout=5.0)
        bad = [r for r in results if r.status not in {tb.CreateAccountStatus.CREATED, tb.CreateAccountStatus.EXISTS}]
        if bad:
            raise LedgerError("failed to create chart of accounts: " + ", ".join(_status_name(r.status) for r in bad))

    async def post_linked(self, legs: list[LedgerLeg], transfer_ids: list[int]) -> list[TransferReceipt]:
        if len(legs) != len(transfer_ids):
            raise LedgerError("each leg needs a transfer id", retryable=False)
        if not legs:
            return []
        transfers: list[tb.Transfer] = []
        for index, (leg, transfer_id) in enumerate(zip(legs, transfer_ids, strict=True)):
            if leg.amount_cents <= 0:
                raise LedgerError("transfer amount must be positive integer cents", retryable=False)
            flags = tb.TransferFlags.LINKED if index < len(legs) - 1 else tb.TransferFlags.NONE
            transfers.append(
                tb.Transfer(
                    id=transfer_id,
                    debit_account_id=leg.debit_account,
                    credit_account_id=leg.credit_account,
                    amount=leg.amount_cents,
                    ledger=self.settings.ledger_id,
                    code=LEDGER_CODE_JOURNAL,
                    flags=flags,
                )
            )
        results = await self._create_transfers(transfers, "post_linked")
        return [
            TransferReceipt(
                transfer_id=str(transfer_id),
                status=_status_name(result.status).lower(),
                leg_idx=leg.leg_idx,
                amount_cents=leg.amount_cents,
                debit_account=leg.debit_account,
                credit_account=leg.credit_account,
            )
            for leg, transfer_id, result in zip(legs, transfer_ids, results, strict=True)
        ]

    async def create_pending(
        self,
        debit_account: int,
        credit_account: int,
        amount_cents: int,
        transfer_id: int,
        timeout_seconds: int | None = None,
    ) -> TransferReceipt:
        if amount_cents <= 0:
            raise LedgerError("pending amount must be positive integer cents", retryable=False)
        timeout = self.settings.approval_hold_timeout_seconds if timeout_seconds is None else timeout_seconds
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0 or timeout > 0xFFFFFFFF:
            raise LedgerError("pending timeout must be a positive number of seconds", retryable=False)
        transfer = tb.Transfer(
            id=transfer_id,
            debit_account_id=debit_account,
            credit_account_id=credit_account,
            amount=amount_cents,
            ledger=self.settings.ledger_id,
            code=LEDGER_CODE_JOURNAL,
            flags=tb.TransferFlags.PENDING,
            timeout=timeout,
        )
        results = await self._create_transfers([transfer], "create_pending")
        return TransferReceipt(
            transfer_id=str(transfer_id),
            status=_status_name(results[0].status).lower(),
            amount_cents=amount_cents,
            debit_account=debit_account,
            credit_account=credit_account,
            pending=True,
            timeout_seconds=timeout,
            timestamp_ns=int(getattr(results[0], "timestamp", 0) or 0),
        )

    async def void_pending(self, pending_id: int, void_transfer_id: int) -> TransferReceipt:
        transfer = tb.Transfer(
            id=void_transfer_id,
            pending_id=pending_id,
            ledger=self.settings.ledger_id,
            code=LEDGER_CODE_JOURNAL,
            flags=tb.TransferFlags.VOID_PENDING_TRANSFER,
        )
        results = await self._create_transfers([transfer], "void_pending")
        return TransferReceipt(transfer_id=str(void_transfer_id), status=_status_name(results[0].status).lower())

    async def post_pending(self, pending_id: int, post_transfer_id: int, amount_cents: int) -> TransferReceipt:
        transfer = tb.Transfer(
            id=post_transfer_id,
            pending_id=pending_id,
            amount=amount_cents,
            ledger=self.settings.ledger_id,
            code=LEDGER_CODE_JOURNAL,
            flags=tb.TransferFlags.POST_PENDING_TRANSFER,
        )
        results = await self._create_transfers([transfer], "post_pending")
        return TransferReceipt(
            transfer_id=str(post_transfer_id), status=_status_name(results[0].status).lower(), amount_cents=amount_cents
        )

    async def lookup_transfer(self, transfer_id: int) -> TransferReceipt | None:
        client = await self._get_client()
        found = await asyncio.wait_for(client.lookup_transfers([transfer_id]), timeout=5.0)
        if not found:
            return None
        t = found[0]
        timeout_seconds = int(t.timeout)
        timestamp_ns = int(t.timestamp)
        return TransferReceipt(
            transfer_id=str(t.id),
            status="found",
            amount_cents=int(t.amount),
            debit_account=int(t.debit_account_id),
            credit_account=int(t.credit_account_id),
            pending=bool(t.flags & tb.TransferFlags.PENDING),
            timeout_seconds=timeout_seconds,
            timestamp_ns=timestamp_ns,
            expired=pending_transfer_expired(timestamp_ns, timeout_seconds),
        )

    async def account_balances(self) -> dict[int, dict[str, int]]:
        client = await self._get_client()
        accounts = await asyncio.wait_for(client.lookup_accounts(list(CHART_OF_ACCOUNTS)), timeout=5.0)
        return {
            int(a.id): {
                "debits_posted": int(a.debits_posted),
                "credits_posted": int(a.credits_posted),
                "debits_pending": int(a.debits_pending),
                "credits_pending": int(a.credits_pending),
                "net_posted": int(a.debits_posted) - int(a.credits_posted),
            }
            for a in accounts
        }

    async def health_check(self) -> bool:
        host_port = self.settings.tigerbeetle_addresses.split(",")[0]
        host, _, port = host_port.partition(":")
        if host in {"", "0.0.0.0"}:  # noqa: S104  # nosec B104 - comparison only; client connects locally
            host = "127.0.0.1"
        try:
            with socket.create_connection((host, int(port or "3000")), timeout=1.0):
                pass
        except OSError:
            return False
        try:
            await self.account_balances()
            return True
        except Exception:  # noqa: BLE001 - readiness probe reports failure rather than raising
            return False

    async def close(self) -> None:
        if self._client is not None:
            await self._client.close()
            self._client = None
