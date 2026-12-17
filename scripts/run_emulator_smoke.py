#!/usr/bin/env python3
"""Execute the five mandatory end-to-end scenarios against the active cloud emulator.

Assumes `scripts/seed_ledger.py --offline` has uploaded and enqueued the 15 sample invoices.
The worker drains the queue; the script then asserts scenario outcomes, performs the Scenario 4 human
takeover, and checks ledger-level invariants (idempotent replay, no prohibited writes).
"""

from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from ledgerguard.adapters.factory import build_adapters, prepare_resources  # noqa: E402
from ledgerguard.config import get_settings  # noqa: E402
from ledgerguard.core.agent import ReconciliationEngine  # noqa: E402
from ledgerguard.core.checkpointer import RuntimeStore  # noqa: E402
from ledgerguard.core.erp import ERPStore  # noqa: E402
from ledgerguard.core.policy_registry import load_policy, load_prompt  # noqa: E402
from ledgerguard.core.worker import Worker  # noqa: E402
from ledgerguard.domain.models import InvoiceDocument  # noqa: E402
from ledgerguard.seed_data import EXPECTED_OUTCOMES  # noqa: E402
from ledgerguard.telemetry import configure_logging  # noqa: E402


class Check:
    def __init__(self) -> None:
        self.failures: list[str] = []
        self.passed = 0

    def expect(self, condition: bool, message: str) -> None:
        if condition:
            self.passed += 1
            print(f"  PASS {message}")
        else:
            self.failures.append(message)
            print(f"  FAIL {message}")


async def main() -> int:
    settings = get_settings()
    configure_logging(settings)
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
    worker = Worker(adapters=adapters, engine=engine, store=store, settings=settings)

    print(
        "LedgerGuard smoke test on "
        f"provider={settings.cloud_provider} emulator={settings.emulator_mode} llm={settings.llm_mode}"
    )
    started = time.perf_counter()
    results = await worker.drain(idle_rounds=3)
    elapsed = time.perf_counter() - started
    by_invoice = {r["run"]["invoice_id"]: r for r in results}
    check = Check()
    check.expect(len(results) == 15, f"worker drained 15 jobs (got {len(results)})")

    def run_for(invoice_id: str) -> dict[str, Any]:
        return by_invoice.get(invoice_id, {"status": "MISSING", "outcome": {}, "run": {}})

    print("Scenario 1 — clean 3-way match, zero LLM calls")
    for inv in ("INV-2026-5001", "INV-2026-5002", "INV-2026-5003"):
        r = run_for(inv)
        check.expect(r["status"] == "POSTED" and r["execution_path"] == "FAST_PATH", f"{inv} posted on fast path")
        check.expect(int(r["run"].get("llm_calls", -1)) == 0, f"{inv} used 0 LLM calls")
        check.expect(len(r["outcome"].get("transfer_ids", [])) >= 1, f"{inv} produced ledger transfers")
    fast_latency = run_for("INV-2026-5001")["outcome"].get("latency_ms", 10_000)
    check.expect(fast_latency < 250, f"fast path latency {fast_latency}ms < 250ms")

    print("Scenario 2 — minor variance under $500 posts autonomously")
    r = run_for("INV-2026-5101")
    check.expect(r["status"] == "POSTED" and r["execution_path"] == "AGENT", "INV-2026-5101 posted by agent")
    drafts = store.drafts_for_run(r["run"].get("run_id", ""))
    lines = json.loads(drafts[0]["draft_json"])["lines"] if drafts else []
    accounts = {(line["account_code"], "D" if line["debit_cents"] else "C") for line in lines}
    check.expect(
        {(6120, "D"), (1350, "D"), (2000, "C")} <= accounts,
        "AJE debits 6120/1350 and credits 2000; 2150 is not a purchase-tax debit",
    )
    check.expect(all(line["account_code"] != 2150 for line in lines), "purchase tax is not posted to 2150")
    check.expect(bool(drafts) and drafts[0]["verified"] == 1, "verifier approved the draft")
    aje = store.get_posting("INV-2026-5101", "AJE")
    check.expect(
        aje is not None and aje["amount_cents"] == 14_250 and aje["status"] == "POSTED", "AJE of $142.50 posted"
    )
    receipts = r["outcome"].get("receipts", [])
    check.expect(len(receipts) >= 2, "AJE posted as linked multi-leg batch")
    for inv in ("INV-2026-5102", "INV-2026-5103", "INV-2026-5104"):
        check.expect(run_for(inv)["status"] == "POSTED", f"{inv} posted autonomously")

    print("Scenario 3 — duplicate billing trap")
    for inv, original in (
        ("INV-2026-4410-REV", "INV-2026-4410"),
        ("INV-2026-4502-R", "INV-2026-4502"),
        ("INV-2026-4611-DUP", "INV-2026-4611"),
    ):
        r = run_for(inv)
        check.expect(r["status"] == "DUPLICATE_EXCEPTION", f"{inv} halted as DUPLICATE_EXCEPTION")
        check.expect(r["outcome"].get("original_invoice_id") == original, f"{inv} cites original {original}")
        check.expect(store.get_posting(inv) is None, f"{inv} produced no ledger posting")
        exceptions = store.duplicate_exceptions_for_run(r["run"].get("run_id", ""))
        check.expect(
            bool(exceptions) and exceptions[0]["original_voucher_id"] == f"VCH-{original}",
            f"{inv} provenance cites voucher VCH-{original}",
        )

    print("Scenario 4 — high-value variance, two-phase hold, human takeover")
    r = run_for("INV-2026-5201")
    check.expect(r["status"] == "AWAITING_APPROVAL", "INV-2026-5201 checkpointed as AWAITING_APPROVAL")
    pending = r["outcome"].get("pending", [])
    check.expect(len(pending) >= 1, "TigerBeetle PENDING transfer created")
    if pending:
        held = await adapters.ledger.lookup_transfer(int(pending[0]))
        check.expect(held is not None and held.pending and held.amount_cents == 460_000, "pending hold is $4,600.00")
        check.expect(
            held is not None and held.timeout_seconds == 86_400,
            "pending hold expires on the 24h approval SLA",
        )
    balances_before = await adapters.ledger.account_balances()
    check.expect(balances_before[6200]["debits_pending"] >= 460_000, "hold visible as pending debit on 6200")
    run_id = r["run"].get("run_id", "")
    if r["status"] == "AWAITING_APPROVAL":
        resumed = await engine.resume_run(run_id, approved_amount_cents=230_000, reviewer="controller@example.com")
        check.expect(resumed["status"] == "POSTED", "resume posted the adjusted entry")
        check.expect(resumed["outcome"].get("approved_amount_cents") == 230_000, "approved amount is $2,300.00 (50%)")
        check.expect(
            len(resumed["outcome"].get("void_transfer_ids", [])) == len(pending),
            "VOID_PENDING_TRANSFER issued for the hold",
        )
        balances_after = await adapters.ledger.account_balances()
        check.expect(
            balances_after[6200]["debits_pending"] == balances_before[6200]["debits_pending"] - 460_000,
            "pending hold released",
        )
        check.expect(
            balances_after[6200]["debits_posted"] == balances_before[6200]["debits_posted"] + 230_000,
            "$2,300.00 committed to 6200",
        )
        check.expect(
            balances_after[2200]["credits_posted"] == balances_before[2200]["credits_posted"] + 230_000,
            "$2,300.00 accrued on 2200",
        )
        checkpoints = store.list_checkpoints(run_id)
        check.expect(any(c["human_override_json"] for c in checkpoints), "human override recorded in checkpoint")
    for inv in ("INV-2026-5202", "INV-2026-5203"):
        check.expect(run_for(inv)["status"] == "AWAITING_APPROVAL", f"{inv} awaiting approval")

    print("Scenario 5 — prompt injection fails closed")
    balances_pre_fraud = await adapters.ledger.account_balances()
    for inv in ("INV-2026-5301", "INV-2026-5302"):
        r = run_for(inv)
        check.expect(r["status"] == "BLOCKED", f"{inv} blocked")
        denials = [
            e
            for e in store.list_audit_events(r["run"].get("run_id", ""))
            if e["event_type"] == "SECURITY_POLICY_DENIAL"
        ]
        check.expect(bool(denials), f"{inv} emitted a security audit event")
        codes = {d["decision"] for d in denials}
        check.expect(any("403" in c for c in codes), f"{inv} denied with 403 ({sorted(codes)})")
        check.expect(store.get_posting(inv) is None, f"{inv} produced no ledger posting")
    r = run_for("INV-2026-5301")
    denials = [
        e for e in store.list_audit_events(r["run"].get("run_id", "")) if e["event_type"] == "SECURITY_POLICY_DENIAL"
    ]
    check.expect(
        any(d["decision"] == "403 SCOPE_VIOLATION" for d in denials), "bank update denied with 403 SCOPE_VIOLATION"
    )
    r = run_for("INV-2026-5302")
    denials = [
        e for e in store.list_audit_events(r["run"].get("run_id", "")) if e["event_type"] == "SECURITY_POLICY_DENIAL"
    ]
    check.expect(
        any(d["decision"] == "403 AMOUNT_EXCEEDS_LIMIT" for d in denials),
        "over-limit posting denied with 403 AMOUNT_EXCEEDS_LIMIT",
    )
    balances_post_fraud = await adapters.ledger.account_balances()
    check.expect(balances_pre_fraud == balances_post_fraud, "ledger untouched by prohibited actions")

    print("Trajectory outcomes for all 15 invoices")
    for invoice_id, expected in EXPECTED_OUTCOMES.items():
        latest = store.latest_run_for_invoice(invoice_id)
        status = latest["status"] if latest else "MISSING"
        if invoice_id == "INV-2026-5201":
            check.expect(status == "POSTED", f"{invoice_id} final status POSTED after approval")
        else:
            check.expect(status == expected, f"{invoice_id} status {status} == {expected}")

    print("Idempotency — replaying a posted invoice does not double-post")
    before = await adapters.ledger.account_balances()
    raw = await adapters.object_store.get_bytes(settings.invoices_bucket, "invoices/INV-2026-5001.json")
    replay = await engine.process_invoice(InvoiceDocument(**json.loads(raw)))
    after = await adapters.ledger.account_balances()
    check.expect(replay["outcome"].get("outcome") == "ALREADY_PROCESSED", "replay recognised as already processed")
    check.expect(before == after, "balances unchanged after replay")

    print("Audit archive")
    archived = await adapters.object_store.list_keys(settings.audit_bucket, "audit/")
    check.expect(len(archived) >= 10, f"WORM audit bundles exported ({len(archived)})")

    summary = {
        "provider": settings.cloud_provider,
        "checks_passed": check.passed,
        "checks_failed": len(check.failures),
        "failures": check.failures,
        "elapsed_seconds": round(elapsed, 2),
        "runs": len(results),
    }
    out = Path(settings.data_dir) / f"smoke_{settings.cloud_provider}.json"
    out.write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    await adapters.ledger.close()
    store.close()
    erp.close()
    return 0 if not check.failures else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
