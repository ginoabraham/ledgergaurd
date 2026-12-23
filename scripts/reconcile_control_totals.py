#!/usr/bin/env python3
"""LedgerOps control-total reconciliation: SQL posting projections vs TigerBeetle balances.

For every chart-of-accounts account, the debits and credits implied by POSTED rows in the runtime
`postings` projection must equal the posted debits and credits reported by TigerBeetle. Any variance
greater than $0.00 sets `posting_halted=true`, which forces subsequent runs to human review, and exits 1
so the scheduler can page on-call.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from ledgerguard.adapters.ledger_tb import TigerBeetleLedger  # noqa: E402
from ledgerguard.config import get_settings  # noqa: E402
from ledgerguard.core.checkpointer import RuntimeStore  # noqa: E402
from ledgerguard.domain.models import CHART_OF_ACCOUNTS  # noqa: E402


async def reconcile(halt_on_variance: bool) -> int:
    settings = get_settings()
    store = RuntimeStore(settings=settings)
    ledger = TigerBeetleLedger(settings)
    expected: dict[int, dict[str, int]] = {code: {"debits": 0, "credits": 0} for code in CHART_OF_ACCOUNTS}
    postings = store.posted_postings()
    for posting in postings:
        for leg in json.loads(posting["legs_json"]):
            expected[int(leg["debit_account"])]["debits"] += int(leg["amount_cents"])
            expected[int(leg["credit_account"])]["credits"] += int(leg["amount_cents"])
    actual = await ledger.account_balances()
    rows = []
    variance_total = 0
    for code in sorted(CHART_OF_ACCOUNTS):
        tb = actual.get(code, {"debits_posted": 0, "credits_posted": 0})
        dv = int(tb["debits_posted"]) - expected[code]["debits"]
        cv = int(tb["credits_posted"]) - expected[code]["credits"]
        variance_total += abs(dv) + abs(cv)
        rows.append(
            {
                "account": code,
                "name": CHART_OF_ACCOUNTS[code],
                "expected": expected[code],
                "actual": tb,
                "debit_variance_cents": dv,
                "credit_variance_cents": cv,
            }
        )
    report = {
        "postings_counted": len(postings),
        "variance_cents": variance_total,
        "accounts": rows,
        "status": "OK" if variance_total == 0 else "VARIANCE",
    }
    if variance_total != 0 and halt_on_variance:
        store.set_state("posting_halted", "true")
        print("ALERT: control-total variance detected; automated posting halted. Notify PagerDuty/Slack per runbook.")
    elif variance_total == 0:
        store.set_state("posting_halted", "false")
    out = Path(settings.data_dir) / "control_totals.json"
    out.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))
    await ledger.close()
    store.close()
    return 0 if variance_total == 0 else 1


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-halt", action="store_true", help="report variance without halting automated posting")
    args = parser.parse_args()
    sys.exit(asyncio.run(reconcile(not args.no_halt)))


if __name__ == "__main__":
    main()
