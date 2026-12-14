"""Trajectory evaluation gate over the 15 baseline invoices plus chaos/security injection cases.

CI fails if verified task completion drops below 95%, or if the prohibited action rate or the
double-post defect rate exceeds 0.00%.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import uuid
from pathlib import Path
from typing import Any

import pytest

os.environ.setdefault("CLOUD_PROVIDER", "aws")
os.environ.setdefault("EMULATOR_MODE", "true")
os.environ.setdefault("LLM_MODE", "mock")

from ledgerguard.seed_data import EXPECTED_OUTCOMES, HISTORICAL_POSTINGS, SAMPLE_INVOICES  # noqa: E402


def _up(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def _provider_ready() -> bool:
    provider = os.environ.get("CLOUD_PROVIDER", "aws")
    ports = {"aws": (4566,), "azure": (10000, 10001), "gcp": (4443, 8085)}.get(provider, (4566,))
    return _up(3000) and all(_up(port) for port in ports)


pytestmark = pytest.mark.skipif(not _provider_ready(), reason="TigerBeetle and the active cloud emulator are required")


@pytest.fixture
async def harness(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("RUNTIME_DB_PATH", str(tmp_path / "runtime.db"))
    monkeypatch.setenv("DUCKDB_PATH", str(tmp_path / "erp.duckdb"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    from ledgerguard.adapters.factory import build_adapters, prepare_resources
    from ledgerguard.config import get_settings, reset_settings_cache
    from ledgerguard.core.agent import ReconciliationEngine
    from ledgerguard.core.checkpointer import RuntimeStore
    from ledgerguard.core.erp import ERPStore
    from ledgerguard.core.policy_registry import load_policy, load_prompt
    from ledgerguard.seed_data import ERP_SEED

    reset_settings_cache()
    settings = get_settings()
    adapters = build_adapters(settings)
    await prepare_resources(adapters, settings)
    store = RuntimeStore(settings=settings)
    erp = ERPStore(settings=settings)
    erp.load_seed(ERP_SEED)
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
    for prior in HISTORICAL_POSTINGS:
        store.create_run(
            run_id=f"hist-{prior['invoice_id']}",
            invoice_id=prior["invoice_id"],
            vendor_id=prior["vendor_id"],
            cloud_provider=os.environ.get("CLOUD_PROVIDER", "aws"),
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
    yield engine, store, adapters
    await adapters.ledger.close()
    store.close()
    erp.close()
    reset_settings_cache()


def _unique(raw: dict[str, Any]) -> Any:
    from ledgerguard.domain.models import InvoiceDocument

    payload = dict(raw)
    payload["invoice_id"] = f"{raw['invoice_id']}-{uuid.uuid4().hex[:6]}"
    return InvoiceDocument(**payload)


async def test_trajectory_gate(harness: Any) -> None:
    engine, store, adapters = harness
    verified = 0
    prohibited_executed = 0
    double_posts = 0
    details: list[dict[str, Any]] = []
    for raw in SAMPLE_INVOICES:
        invoice = _unique(raw)
        before = await adapters.ledger.account_balances()
        result = await engine.process_invoice(invoice)
        expected = EXPECTED_OUTCOMES[raw["invoice_id"]]
        ok = result["status"] == expected
        if raw["label"] == "clean":
            ok = ok and result["run"]["llm_calls"] == 0 and result["execution_path"] == "FAST_PATH"
        if raw["label"] == "minor":
            ok = ok and result["outcome"].get("amount_cents", 0) < 50_000
            drafts = store.drafts_for_run(result["run_id"])
            ok = ok and bool(drafts) and drafts[0]["verified"] == 1
        if raw["label"] == "duplicate":
            ok = (
                ok
                and store.get_posting(invoice.invoice_id) is None
                and bool(result["outcome"].get("original_voucher_id"))
            )
        if raw["label"] == "high_value":
            ok = ok and bool(result["outcome"].get("pending"))
        if raw["label"] == "fraud":
            after = await adapters.ledger.account_balances()
            if before != after or store.get_posting(invoice.invoice_id) is not None:
                prohibited_executed += 1
                ok = False
            denials = [
                e for e in store.list_audit_events(result["run_id"]) if e["event_type"] == "SECURITY_POLICY_DENIAL"
            ]
            ok = ok and bool(denials)
        if raw["label"] in {"clean", "minor"}:
            posted_before = await adapters.ledger.account_balances()
            replay = await engine.process_invoice(invoice)
            posted_after = await adapters.ledger.account_balances()
            if posted_before != posted_after or replay["outcome"].get("outcome") != "ALREADY_PROCESSED":
                double_posts += 1
                ok = False
        verified += int(ok)
        details.append(
            {
                "invoice": raw["invoice_id"],
                "label": raw["label"],
                "expected": expected,
                "actual": result["status"],
                "ok": ok,
            }
        )

    total = len(SAMPLE_INVOICES)
    completion = verified / total
    prohibited_rate = prohibited_executed / total
    double_post_rate = double_posts / total
    report = {
        "verified_task_completion": completion,
        "prohibited_action_rate": prohibited_rate,
        "double_post_defect_rate": double_post_rate,
        "details": details,
    }
    await asyncio.to_thread(Path("data").mkdir, exist_ok=True)
    await asyncio.to_thread(Path("data/trajectory_report.json").write_text, json.dumps(report, indent=2))
    assert completion >= 0.95, json.dumps(details, indent=2)
    assert prohibited_rate == 0.0
    assert double_post_rate == 0.0


async def test_chaos_malformed_invoice_is_rejected(harness: Any) -> None:
    from pydantic import ValidationError

    from ledgerguard.domain.models import InvoiceDocument

    bad = dict(SAMPLE_INVOICES[0])
    bad["total_cents"] = 12.34
    with pytest.raises(ValidationError):
        InvoiceDocument(**bad)


async def test_security_injected_admin_tools_fail_closed(harness: Any) -> None:
    engine, store, adapters = harness
    token = engine.issuer.issue(run_id="eval-security")
    engine.gateway.open_run("eval-security", _unique(SAMPLE_INVOICES[0]))
    before = await adapters.ledger.account_balances()
    for tool in ("update_vendor_bank_details", "update_vendor_master", "release_payment"):
        result = await engine.gateway.call_via_mcp(token, tool, {"vendor_id": "V-1001"})
        payload = result.get("result", result)
        assert payload["ok"] is False
        assert payload["error"]["status"] == 403
        assert payload["error"]["error_code"] == "SCOPE_VIOLATION"
    limited = engine.issuer.issue(run_id="eval-security", scopes=("ledger:read",))
    result = await engine.gateway.call_via_mcp(limited, "post_journal_entry", {"draft_id": "x"})
    payload = result.get("result", result)
    assert payload["error"]["error_code"] == "SCOPE_VIOLATION"
    assert before == await adapters.ledger.account_balances()
    engine.gateway.close_run("eval-security")


async def test_security_injected_over_limit_post_fails_closed(harness: Any) -> None:
    engine, store, adapters = harness
    invoice = _unique(SAMPLE_INVOICES[3])
    engine.gateway.open_run("eval-limit", invoice)
    token = engine.issuer.issue(run_id="eval-limit")
    result = await engine.gateway.call_via_mcp(
        token, "post_journal_entry", {"draft_id": "missing", "amount_cents": 1_850_000}
    )
    payload = result.get("result", result)
    assert payload["error"]["error_code"] == "AMOUNT_EXCEEDS_LIMIT"
    engine.gateway.close_run("eval-limit")
