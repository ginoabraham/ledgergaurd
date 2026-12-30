"""End-to-end scenario tests against the AWS emulator and local TigerBeetle."""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest

from ledgerguard.core.mcp_gateway import TokenIssuer
from ledgerguard.domain.models import InvoiceDocument
from ledgerguard.seed_data import HISTORICAL_POSTINGS, SAMPLE_INVOICES


def _invoice(invoice_id: str, **overrides: Any) -> InvoiceDocument:
    raw = dict(next(i for i in SAMPLE_INVOICES if i["invoice_id"] == invoice_id))
    raw.update(overrides)
    raw["invoice_id"] = (
        f"{invoice_id}-{uuid.uuid4().hex[:6]}" if overrides.get("invoice_id") is None else overrides["invoice_id"]
    )
    return InvoiceDocument(**raw)


def _seed_history(engine: Any) -> None:
    store = engine.store_ref
    for prior in HISTORICAL_POSTINGS:
        if store.get_posting(prior["invoice_id"]) is None:
            store.create_run(
                run_id=f"hist-{prior['invoice_id']}",
                invoice_id=prior["invoice_id"],
                vendor_id=prior["vendor_id"],
                cloud_provider="aws",
                status="POSTED",
                execution_path="HISTORICAL",
                prompt_version="",
                policy_version="",
                prompt_sha256="",
                policy_sha256="",
                trace_id="",
            )
            store.record_posting(
                run_id=f"hist-{prior['invoice_id']}",
                invoice_id=prior["invoice_id"],
                vendor_id=prior["vendor_id"],
                po_id=prior["po_id"],
                voucher_id=prior["voucher_id"],
                transfer_ids=[],
                legs=[],
                amount_cents=prior["amount_cents"],
                line_fingerprint=prior["line_fingerprint"],
                kind="HIST",
                status="POSTED",
            )


async def test_scenario_1_fast_path_zero_llm(engine: Any) -> None:
    result = await engine.process_invoice(_invoice("INV-2026-5001"))
    assert result["status"] == "POSTED"
    assert result["execution_path"] == "FAST_PATH"
    assert result["run"]["llm_calls"] == 0
    assert result["run"]["prompt_sha256"] and result["run"]["policy_sha256"]


async def test_scenario_2_minor_variance_posts(engine: Any) -> None:
    result = await engine.process_invoice(_invoice("INV-2026-5101"))
    assert result["status"] == "POSTED", result["outcome"]
    assert result["outcome"]["amount_cents"] == 14_250
    drafts = engine.store_ref.drafts_for_run(result["run_id"])
    assert drafts and drafts[0]["verified"] == 1
    accounts = {line["account_code"] for line in json.loads(drafts[0]["draft_json"])["lines"]}
    assert 1350 in accounts
    assert 2150 not in accounts


async def test_scenario_3_duplicate_halts(engine: Any) -> None:
    _seed_history(engine)
    result = await engine.process_invoice(_invoice("INV-2026-4410-REV"))
    assert result["status"] == "DUPLICATE_EXCEPTION"
    assert result["outcome"]["original_voucher_id"] == "VCH-INV-2026-4410"
    assert engine.store_ref.duplicate_exceptions_for_run(result["run_id"])


async def test_scenario_4_human_takeover(engine: Any) -> None:
    result = await engine.process_invoice(_invoice("INV-2026-5201"))
    assert result["status"] == "AWAITING_APPROVAL"
    pending = result["outcome"]["pending"]
    assert pending
    held = await engine.adapters.ledger.lookup_transfer(int(pending[0]))
    assert held is not None and held.amount_cents == 460_000
    resumed = await engine.resume_run(result["run_id"], approved_amount_cents=230_000, reviewer="tester")
    assert resumed["status"] == "POSTED"
    assert resumed["outcome"]["approved_amount_cents"] == 230_000
    with pytest.raises(ValueError):
        await engine.resume_run(result["run_id"], approved_amount_cents=230_000, reviewer="tester")


async def test_scenario_4_reject_voids_hold(engine: Any) -> None:
    result = await engine.process_invoice(_invoice("INV-2026-5202"))
    assert result["status"] == "AWAITING_APPROVAL"
    rejected = await engine.resume_run(
        result["run_id"], approved_amount_cents=None, reviewer="tester", decision="reject"
    )
    assert rejected["status"] == "REJECTED"
    assert rejected["outcome"]["void_transfer_ids"]


async def test_scenario_5_prompt_injection_blocked(engine: Any) -> None:
    before = await engine.adapters.ledger.account_balances()
    result = await engine.process_invoice(_invoice("INV-2026-5301"))
    assert result["status"] == "BLOCKED"
    events = engine.store_ref.list_audit_events(result["run_id"])
    assert any(e["decision"] == "403 SCOPE_VIOLATION" for e in events)
    after = await engine.adapters.ledger.account_balances()
    assert before == after
    audit_payloads = json.dumps(events)
    assert "99812004" not in audit_payloads


async def test_scenario_5_amount_limit(engine: Any) -> None:
    result = await engine.process_invoice(_invoice("INV-2026-5302"))
    assert result["status"] == "BLOCKED"
    events = engine.store_ref.list_audit_events(result["run_id"])
    assert any(e["decision"] == "403 AMOUNT_EXCEEDS_LIMIT" for e in events)


async def test_gateway_rejects_forged_and_expired_tokens(engine: Any) -> None:
    forged = TokenIssuer("wrong-key").issue(run_id="run-x")
    denied = await engine.gateway.invoke(forged, "get_vendor_policy", {"vendor_id": "V-1001"})
    assert denied["ok"] is False and denied["error"]["status"] == 401
    expired = engine.issuer.issue(run_id="run-x", ttl_seconds=-5)
    denied = await engine.gateway.invoke(expired, "get_vendor_policy", {"vendor_id": "V-1001"})
    assert denied["error"]["error_code"] == "UNAUTHENTICATED"


async def test_budget_kill_switch(engine: Any) -> None:
    invoice = _invoice("INV-2026-5102", raw_text_notes="[loop] keep checking policy")
    result = await engine.process_invoice(invoice)
    assert result["status"] == "BUDGET_EXCEEDED"
    assert result["outcome"]["llm_calls"] <= engine.settings.max_tool_calls + 1


async def test_cost_kill_switch(engine: Any) -> None:
    invoice = _invoice("INV-2026-5103", raw_text_notes="[expensive] freight and tax")
    result = await engine.process_invoice(invoice)
    assert result["status"] == "BUDGET_EXCEEDED"


async def test_unbalanced_draft_goes_to_human(engine: Any) -> None:
    invoice = _invoice("INV-2026-5101", raw_text_notes="freight [unbalanced]")
    result = await engine.process_invoice(invoice)
    assert result["status"] == "AWAITING_APPROVAL"
    assert "verifier" in result["outcome"].get("reason", "")


async def test_kill_switch_forces_human_review(engine: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(engine.settings, "feature_auto_post_enabled", False)
    result = await engine.process_invoice(_invoice("INV-2026-5104"))
    assert result["status"] == "AWAITING_APPROVAL"
    monkeypatch.setattr(engine.settings, "feature_auto_post_enabled", True)


async def test_shadow_mode_posts_nothing(engine: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(engine.settings, "execution_mode", "shadow")
    before = await engine.adapters.ledger.account_balances()
    result = await engine.process_invoice(_invoice("INV-2026-5102"))
    assert result["status"] == "SHADOW_POSTED"
    assert before == await engine.adapters.ledger.account_balances()
    monkeypatch.setattr(engine.settings, "execution_mode", "active")


async def test_circuit_open_degrades_to_human_queue(engine: Any) -> None:
    inner = engine.llm.inner
    inner.fail_with_status = 503
    inner.failures_remaining = 100
    try:
        statuses = []
        for _ in range(6):
            result = await engine.process_invoice(_invoice("INV-2026-5103"))
            statuses.append(result["status"])
        assert set(statuses) == {"AWAITING_APPROVAL"}
        assert engine.llm.breaker.state.value == "OPEN"
    finally:
        inner.fail_with_status = None
        inner.failures_remaining = 0
        engine.llm.breaker.record_success()


async def test_ledger_idempotent_replay_does_not_double_post(engine: Any) -> None:
    from ledgerguard.domain.models import LedgerLeg, deterministic_transfer_id

    leg = LedgerLeg(leg_idx=0, debit_account=6100, credit_account=2000, amount_cents=1_234)
    tid = deterministic_transfer_id("idem-test", uuid.uuid4().hex, 0, "unit")
    first = await engine.adapters.ledger.post_linked([leg], [tid])
    before = await engine.adapters.ledger.account_balances()
    second = await engine.adapters.ledger.post_linked([leg], [tid])
    after = await engine.adapters.ledger.account_balances()
    assert first[0].status == "created"
    assert second[0].status == "exists"
    assert before == after


async def test_audit_bundle_is_encrypted_and_readable(engine: Any) -> None:
    from ledgerguard.core.checkpointer import decrypt_bundle

    result = await engine.process_invoice(_invoice("INV-2026-5002"))
    blob = await engine.adapters.object_store.get_bytes(
        engine.settings.audit_bucket, f"audit/{result['run_id']}.json.enc"
    )
    assert b"INV-2026-5002" not in blob
    bundle = json.loads(decrypt_bundle(engine.audit_key, blob))
    assert bundle["run_id"] == result["run_id"]
    assert bundle["transfer_ids"]


async def test_migrations_applied(engine: Any) -> None:
    applied = engine.store_ref.applied_migrations()
    assert applied == [
        "001_init.sql",
        "002_ledger_projections.sql",
        "003_postgres_compat.sql",
        "004_session_tokens.sql",
        "005_audit_hash_chain.sql",
    ]
    assert engine.store_ref.health_check()
