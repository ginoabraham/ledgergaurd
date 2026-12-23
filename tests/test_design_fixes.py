"""Regression tests for the design concerns fixed on this branch."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from ledgerguard.adapters.factory import AdapterBundle
from ledgerguard.adapters.gcp.pubsub_queue import PubSubMessageQueue, latest_undelivered_count
from ledgerguard.adapters.ledger_tb import TigerBeetleLedger, pending_transfer_expired
from ledgerguard.adapters.llm_claude import MockLLMAdapter
from ledgerguard.config import Settings
from ledgerguard.core.agent import ReconciliationEngine
from ledgerguard.core.checkpointer import RuntimeStore
from ledgerguard.core.erp import ERPStore
from ledgerguard.core.journal import legs_from_lines, purchase_tax_leg, resolve_reviewed_lines
from ledgerguard.core.policy_registry import load_policy, load_prompt
from ledgerguard.core.sessions import TokenIssuer
from ledgerguard.domain.exceptions import AuthenticationError, LedgerError
from ledgerguard.domain.models import (
    ACCOUNT_INPUT_TAX,
    ACCOUNT_SALES_TAX,
    CHART_OF_ACCOUNTS,
    AdjustingEntryDraft,
    InvoiceDocument,
    JournalLine,
    LedgerLeg,
    ProvenanceRef,
    TransferReceipt,
)
from ledgerguard.seed_data import ERP_SEED, SAMPLE_INVOICES


def test_purchase_tax_posts_to_input_tax_not_sales_tax_payable() -> None:
    leg = purchase_tax_leg(4_250, 2)
    assert leg.debit_account == ACCOUNT_INPUT_TAX == 1350
    assert leg.credit_account == 2000
    assert CHART_OF_ACCOUNTS[ACCOUNT_SALES_TAX] == "Sales Tax Payable"
    assert CHART_OF_ACCOUNTS[ACCOUNT_INPUT_TAX] == "Input Tax Recoverable"
    draft = MockLLMAdapter()._draft_arguments(
        {
            "invoice_id": "INV-2026-5101",
            "po_id": "PO-77010",
            "vendor_id": "V-1001",
            "label": "minor",
            "freight_cents": 10_000,
            "tax_cents": 4_250,
            "total_cents": 114_250,
        },
        {"variance_cents": 14_250, "po_total_cents": 100_000},
        {},
    )
    accounts = {line["account_code"] for line in draft["lines"]}
    assert accounts == {6120, 1350, 2000}


def test_pending_expiry_uses_timeout_seconds() -> None:
    start = 1_000_000_000
    assert pending_transfer_expired(start, 86_400, now_ns=start + 86_400 * 1_000_000_000) is True
    assert pending_transfer_expired(start, 86_400, now_ns=start + 86_399 * 1_000_000_000) is False
    assert pending_transfer_expired(start, 0, now_ns=start + 10**18) is False


def test_jti_is_recorded_in_sqlite_and_bound_to_the_run(tmp_path: Any) -> None:
    store = RuntimeStore(path=str(tmp_path / "runtime.db"))
    try:
        assert "004_session_tokens.sql" in store.applied_migrations()
        issuer = TokenIssuer("unit-test-key", registry=store)
        token = issuer.issue(run_id="run-1", subject="ledgerguard-agent")
        verifier = issuer.for_verifier()
        assert verifier.can_issue is False
        claims = verifier.verify(token)
        row = store.get_session_jti(claims.jti)
        assert row is not None and row["run_id"] == "run-1"
        store.execute("UPDATE session_tokens SET run_id = ? WHERE jti = ?", ("other-run", claims.jti))
        with pytest.raises(AuthenticationError, match="not bound"):
            verifier.verify(token)
    finally:
        store.close()


def test_reviewed_lines_keep_the_reviewer_split() -> None:
    proposed = [
        JournalLine(account_code=6120, debit_cents=10_000, credit_cents=0, memo="freight"),
        JournalLine(account_code=1350, debit_cents=4_250, credit_cents=0, memo="tax"),
        JournalLine(account_code=2000, debit_cents=0, credit_cents=14_250, memo="ap"),
    ]
    edited = resolve_reviewed_lines(
        proposed,
        [
            {"account_code": 6120, "debit_cents": 10_000, "credit_cents": 0},
            {"account_code": 1350, "debit_cents": 2_000, "credit_cents": 0},
            {"account_code": 2000, "debit_cents": 0, "credit_cents": 12_000},
        ],
    )
    assert [(line.account_code, line.debit_cents, line.credit_cents) for line in edited] == [
        (6120, 10_000, 0),
        (1350, 2_000, 0),
        (2000, 0, 12_000),
    ]
    with pytest.raises(ValueError, match="balance"):
        resolve_reviewed_lines(
            proposed,
            [
                {"account_code": 6120, "debit_cents": 10_000, "credit_cents": 0},
                {"account_code": 1350, "debit_cents": 4_250, "credit_cents": 0},
                {"account_code": 2000, "debit_cents": 0, "credit_cents": 10_000},
            ],
        )
    with pytest.raises(ValueError, match="cannot change account"):
        resolve_reviewed_lines(
            proposed,
            [
                {"account_code": 6100, "debit_cents": 10_000, "credit_cents": 0},
                {"account_code": 1350, "debit_cents": 4_250, "credit_cents": 0},
                {"account_code": 2000, "debit_cents": 0, "credit_cents": 14_250},
            ],
        )


def test_latest_undelivered_count_uses_the_newest_point() -> None:
    older = _point(seconds=10, value=4)
    newer = _point(seconds=20, value=9)
    assert latest_undelivered_count([SimpleNamespace(points=[older, newer])]) == 9
    assert latest_undelivered_count([]) is None


async def test_pubsub_depth_uses_monitoring_outside_the_emulator() -> None:
    emulator = _queue(emulator_mode=True, inflight=2)
    emulator._read_undelivered = lambda _name: 99  # type: ignore[method-assign]
    assert await emulator.depth("jobs") == 2

    live = _queue(emulator_mode=False, inflight=2)
    live._read_undelivered = lambda _name: 7  # type: ignore[method-assign]
    assert await live.depth("jobs") == 7

    fallback = _queue(emulator_mode=False, inflight=3)

    def boom(_name: str) -> int:
        raise RuntimeError("monitoring unavailable")

    fallback._read_undelivered = boom  # type: ignore[method-assign]
    assert await fallback.depth("jobs") == 3

    empty = _queue(emulator_mode=False, inflight=3)
    empty._read_undelivered = lambda _name: None  # type: ignore[method-assign]
    assert await empty.depth("jobs") == 0


async def test_resume_posts_reviewer_lines_after_the_verifier(tmp_path: Any) -> None:
    ledger = FakeLedger()
    engine, store = _engine(tmp_path, ledger)
    try:
        assert engine.issuer.can_issue is True
        assert engine.gateway.issuer.can_issue is False
        run_id = _awaiting(engine, store)
        result = await engine.resume_run(
            run_id,
            approved_amount_cents=12_000,
            reviewer="controller@example.com",
            lines=[
                {"account_code": 6120, "debit_cents": 10_000, "credit_cents": 0},
                {"account_code": 1350, "debit_cents": 2_000, "credit_cents": 0},
                {"account_code": 2000, "debit_cents": 0, "credit_cents": 12_000},
            ],
        )
        assert result["status"] == "POSTED"
        assert result["outcome"]["line_edits"] is True
        assert [(leg.debit_account, leg.credit_account, leg.amount_cents) for leg in ledger.posted[0]] == [
            (6120, 2000, 10_000),
            (1350, 2000, 2_000),
        ]
        assert ledger.voids
        events = store.list_audit_events(run_id)
        assert any(event["event_type"] == "VERIFIER" and event["decision"] == "PASS" for event in events)
    finally:
        store.close()
        engine.erp.close()


async def test_resume_rejects_unbalanced_lines_without_releasing_the_hold(tmp_path: Any) -> None:
    ledger = FakeLedger()
    engine, store = _engine(tmp_path, ledger)
    try:
        run_id = _awaiting(engine, store)
        with pytest.raises(ValueError, match="balance"):
            await engine.resume_run(
                run_id,
                approved_amount_cents=None,
                reviewer="controller@example.com",
                lines=[
                    {"account_code": 6120, "debit_cents": 10_000, "credit_cents": 0},
                    {"account_code": 1350, "debit_cents": 4_250, "credit_cents": 0},
                    {"account_code": 2000, "debit_cents": 0, "credit_cents": 10_000},
                ],
            )
        assert ledger.voids == []
        assert ledger.posted == []
        assert store.get_run(run_id)["status"] == "AWAITING_APPROVAL"
    finally:
        store.close()
        engine.erp.close()


async def test_expired_hold_still_posts_the_approved_amount(tmp_path: Any) -> None:
    ledger = FakeLedger(expire=True)
    engine, store = _engine(tmp_path, ledger)
    try:
        run_id = _awaiting(engine, store)
        result = await engine.resume_run(run_id, approved_amount_cents=None, reviewer="controller@example.com")
        assert result["status"] == "POSTED"
        assert result["outcome"]["hold_released"] is True
        assert result["outcome"]["void_transfer_ids"] == []
        assert ledger.posted
        assert any(event["event_type"] == "HOLD_EXPIRED" for event in store.list_audit_events(run_id))
        assert store.get_run(run_id)["status"] == "POSTED"
    finally:
        store.close()
        engine.erp.close()


async def test_mcp_session_token_accepts_request_metadata_and_the_argument(tmp_path: Any) -> None:
    from fastmcp import Client

    ledger = FakeLedger()
    engine, store = _engine(tmp_path, ledger)
    try:
        token = engine.issuer.issue(run_id="run-meta")
        in_process = await engine.gateway.call_via_mcp(token, "get_vendor_policy", {"vendor_id": "V-1001"})
        assert in_process["ok"] is True
        assert in_process["vendor_id"] == "V-1001"

        async with Client(engine.gateway.mcp) as client:
            via_meta = await client.call_tool(
                "get_vendor_policy",
                {"arguments": {"vendor_id": "V-1001"}},
                meta={"session_token": token},
            )
            missing = await client.call_tool(
                "get_vendor_policy",
                {"arguments": {"vendor_id": "V-1001"}},
            )
        assert _tool_body(via_meta)["ok"] is True
        assert _tool_body(via_meta)["vendor_id"] == "V-1001"
        denied = _tool_body(missing)
        assert denied["ok"] is False
        assert denied["error"]["status"] == 401
    finally:
        store.close()
        engine.erp.close()


def _tool_body(result: Any) -> dict[str, Any]:
    payload = result.data if isinstance(getattr(result, "data", None), dict) else result.structured_content
    assert isinstance(payload, dict)
    inner = payload.get("result", payload)
    assert isinstance(inner, dict)
    return inner


def _point(*, seconds: int, value: int) -> SimpleNamespace:
    return SimpleNamespace(
        interval=SimpleNamespace(end_time=SimpleNamespace(seconds=seconds, nanos=0)),
        value=SimpleNamespace(int64_value=value, double_value=None),
    )


def _queue(*, emulator_mode: bool, inflight: int) -> PubSubMessageQueue:
    queue = PubSubMessageQueue.__new__(PubSubMessageQueue)
    queue.settings = Settings(emulator_mode=emulator_mode, gcp_project_id="ledgerguard-local")
    queue.project = "ledgerguard-local"
    queue._inflight = {f"h{index}": ("jobs", None) for index in range(inflight)}  # type: ignore[assignment]
    queue._monitoring_client = None
    return queue


class FakeLedger:
    def __init__(self, *, expire: bool = False) -> None:
        self.expire = expire
        self.voids: list[tuple[int, int]] = []
        self.posted: list[list[LedgerLeg]] = []

    async def void_pending(self, pending_id: int, void_transfer_id: int) -> TransferReceipt:
        if self.expire:
            raise LedgerError("TigerBeetle rejected transfer batch: #0:PENDING_TRANSFER_EXPIRED")
        self.voids.append((pending_id, void_transfer_id))
        return TransferReceipt(transfer_id=str(void_transfer_id), status="created")

    async def post_linked(self, legs: list[LedgerLeg], transfer_ids: list[int]) -> list[TransferReceipt]:
        self.posted.append(legs)
        return [
            TransferReceipt(
                transfer_id=str(transfer_id),
                status="created",
                leg_idx=leg.leg_idx,
                amount_cents=leg.amount_cents,
                debit_account=leg.debit_account,
                credit_account=leg.credit_account,
            )
            for leg, transfer_id in zip(legs, transfer_ids, strict=True)
        ]


def _engine(tmp_path: Any, ledger: FakeLedger) -> tuple[ReconciliationEngine, RuntimeStore]:
    settings = Settings(
        runtime_db_path=str(tmp_path / "runtime.db"),
        duckdb_path=str(tmp_path / "erp.duckdb"),
        data_dir=str(tmp_path),
        emulator_mode=True,
        llm_mode="mock",
    )
    store = RuntimeStore(path=settings.runtime_db_path, settings=settings)
    erp = ERPStore(path=settings.duckdb_path, settings=settings)
    erp.load_seed(ERP_SEED)
    adapters = AdapterBundle(
        provider="aws",
        object_store=None,  # type: ignore[arg-type]
        queue=None,  # type: ignore[arg-type]
        secrets=None,  # type: ignore[arg-type]
        ledger=ledger,  # type: ignore[arg-type]
        llm=MockLLMAdapter(settings),
    )
    engine = ReconciliationEngine(
        adapters=adapters,
        store=store,
        erp=erp,
        settings=settings,
        prompt=load_prompt(settings),
        policy=load_policy(settings),
    )
    engine.erp = erp
    return engine, store


def _awaiting(engine: ReconciliationEngine, store: RuntimeStore) -> str:
    invoice = InvoiceDocument(**next(row for row in SAMPLE_INVOICES if row["invoice_id"] == "INV-2026-5101"))
    run_id = "run-review"
    store.create_run(
        run_id=run_id,
        invoice_id=invoice.invoice_id,
        vendor_id=invoice.vendor_id,
        cloud_provider="aws",
        status="AWAITING_APPROVAL",
        execution_path="HUMAN_REVIEW",
        prompt_version="v1",
        policy_version="v1",
        prompt_sha256="p",
        policy_sha256="q",
        trace_id="t",
    )
    lines = [
        JournalLine(account_code=6120, debit_cents=10_000, credit_cents=0, memo="freight"),
        JournalLine(account_code=1350, debit_cents=4_250, credit_cents=0, memo="tax"),
        JournalLine(account_code=2000, debit_cents=0, credit_cents=14_250, memo="ap"),
    ]
    draft = AdjustingEntryDraft(
        draft_id="draft-1",
        run_id=run_id,
        invoice_id=invoice.invoice_id,
        lines=lines,
        rationale="freight and input tax",
        provenance=[
            ProvenanceRef(source_type="PO", record_id=invoice.po_id, excerpt="purchase order"),
            ProvenanceRef(source_type="INVOICE", record_id=invoice.invoice_id, excerpt="vendor invoice"),
        ],
        idempotency_key="k",
    )
    store.save_draft(draft.draft_id, run_id, invoice.invoice_id, draft.model_dump(mode="json"))
    store.save_checkpoint(
        run_id=run_id,
        step_num=1,
        node_name="ingest",
        state={"invoice": invoice.model_dump(mode="json")},
    )
    store.save_checkpoint(
        run_id=run_id,
        step_num=5,
        node_name="awaiting_approval",
        state={
            "amount_cents": 14_250,
            "draft_id": draft.draft_id,
            "legs": [leg.model_dump() for leg in legs_from_lines(lines)],
            "pending": ["99"],
            "hold_timeout_seconds": 86_400,
        },
        pending_transfer_ids=["99"],
    )
    return run_id


async def test_pending_timeout_matches_approval_sla() -> None:
    import tigerbeetle as tb

    ledger = TigerBeetleLedger(Settings(approval_hold_timeout_seconds=86_400))
    seen: dict[str, Any] = {}

    async def capture(transfers: list[Any], operation: str) -> list[Any]:
        seen["transfers"] = transfers
        seen["operation"] = operation
        return [SimpleNamespace(status=tb.CreateTransferStatus.CREATED, timestamp=5_000)]

    ledger._create_transfers = capture  # type: ignore[method-assign]
    receipt = await ledger.create_pending(6200, 2200, 100, 7)
    assert seen["operation"] == "create_pending"
    assert seen["transfers"][0].timeout == 86_400
    assert seen["transfers"][0].flags & tb.TransferFlags.PENDING
    assert receipt.timeout_seconds == 86_400
    assert receipt.pending is True
