#!/usr/bin/env python3
"""Seed TigerBeetle, DuckDB ERP tables, historical postings, and the active cloud emulator.

Usage:
    python scripts/seed_ledger.py --offline [--reset]

`--offline` uses the bundled normalized sample JSONs under fixtures/ (derived from FATURA layouts) so
CI and emulator tests never block on external downloads. Without `--offline` the script still seeds from
the bundled fixtures and additionally records the public dataset references for traceability.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from ledgerguard.adapters.factory import build_adapters, prepare_resources  # noqa: E402
from ledgerguard.config import get_settings  # noqa: E402
from ledgerguard.core.checkpointer import RuntimeStore  # noqa: E402
from ledgerguard.core.erp import ERPStore  # noqa: E402
from ledgerguard.domain.models import ACCOUNT_AP_CONTROL, InvoiceDocument, LedgerLeg, deterministic_transfer_id  # noqa: E402
from ledgerguard.seed_data import ERP_SEED, HISTORICAL_POSTINGS, SAMPLE_INVOICES  # noqa: E402
from ledgerguard.telemetry import configure_logging, get_logger  # noqa: E402

PUBLIC_DATASETS = [
    "https://zenodo.org/record/8261508",
    "https://huggingface.co/datasets/thoughtworks/document-processing-benchmark",
    "https://www.kaggle.com/datasets/ziya07/accounting-data-for-financial-management",
    "https://github.com/MicrosoftDocs/common-data-model-and-service/blob/master/common-data-model/schema/core/operationsCommon/Entities/Finance/GeneralLedger/GeneralJournalAccountEntryEntity.md",
]


def load_fixtures(
    offline: bool,
) -> tuple[dict[str, list[dict[str, object]]], list[dict[str, object]], list[dict[str, object]]]:
    fixtures = ROOT / "fixtures"
    if (fixtures / "erp_seed.json").exists():
        erp = json.loads((fixtures / "erp_seed.json").read_text())
        historical = json.loads((fixtures / "historical_postings.json").read_text())
        invoices = [json.loads(p.read_text()) for p in sorted((fixtures / "sample_invoices").glob("*.json"))]
    else:
        erp, historical, invoices = ERP_SEED, HISTORICAL_POSTINGS, SAMPLE_INVOICES
    if not offline:
        print(
            "Online mode: bundled fixtures are used; reference datasets documented in README:",
            *PUBLIC_DATASETS,
            sep="\n  ",
        )
    return erp, historical, invoices


async def seed(offline: bool, reset: bool) -> dict[str, object]:
    settings = get_settings()
    configure_logging(settings)
    log = get_logger("ledgerguard.seed")
    data_dir = Path(settings.data_dir)

    def _prepare_dirs() -> None:
        data_dir.mkdir(parents=True, exist_ok=True)
        if reset:
            for path in (settings.runtime_db_path, settings.duckdb_path):
                for suffix in ("", "-wal", "-shm"):
                    p = Path(path + suffix)
                    if p.exists():
                        p.unlink()
            shutil.rmtree(data_dir / "tigerbeetle", ignore_errors=True)

    await asyncio.to_thread(_prepare_dirs)

    erp_seed, historical, invoices = load_fixtures(offline)
    adapters = build_adapters(settings)
    await prepare_resources(adapters, settings)

    erp = ERPStore(settings=settings)
    erp.load_seed(erp_seed)  # type: ignore[arg-type]
    store = RuntimeStore(settings=settings)

    await adapters.ledger.ensure_accounts()

    # Historical baseline postings: one balanced transfer per previously posted invoice.
    for prior in historical:
        run_id = f"hist-{prior['invoice_id']}"
        store.create_run(
            run_id=run_id,
            invoice_id=str(prior["invoice_id"]),
            vendor_id=str(prior["vendor_id"]),
            cloud_provider=settings.cloud_provider,
            status="POSTED",
            execution_path="HISTORICAL",
            prompt_version="",
            policy_version="",
            prompt_sha256="",
            policy_sha256="",
            trace_id="",
        )
        leg = LedgerLeg(
            leg_idx=0,
            debit_account=int(prior["expense_account"]),
            credit_account=ACCOUNT_AP_CONTROL,
            amount_cents=int(prior["amount_cents"]),
            memo="Historical baseline posting",
        )
        transfer_id = deterministic_transfer_id(run_id, str(prior["invoice_id"]), 0, "historical")
        receipts = await adapters.ledger.post_linked([leg], [transfer_id])
        posted_at = (
            (datetime.now(UTC) - timedelta(days=int(prior["posted_days_ago"]))).replace(microsecond=0).isoformat()
        )
        store.record_posting(
            run_id=run_id,
            invoice_id=str(prior["invoice_id"]),
            vendor_id=str(prior["vendor_id"]),
            po_id=str(prior["po_id"]),
            voucher_id=str(prior["voucher_id"]),
            transfer_ids=[r.transfer_id for r in receipts],
            legs=[leg.model_dump()],
            amount_cents=int(prior["amount_cents"]),
            line_fingerprint=str(prior["line_fingerprint"]),
            kind="HIST",
            status="POSTED",
            posted_at=posted_at,
        )

    uploaded = 0
    for raw in invoices:
        invoice = InvoiceDocument(**raw)
        key = f"invoices/{invoice.invoice_id}.json"
        await adapters.object_store.put_bytes(settings.invoices_bucket, key, json.dumps(raw).encode())
        await adapters.queue.publish(
            settings.jobs_queue,
            {"invoice_id": invoice.invoice_id, "bucket": settings.invoices_bucket, "key": key},
            dedup_id=f"seed:{invoice.invoice_id}",
        )
        uploaded += 1

    balances = await adapters.ledger.account_balances()
    (data_dir / "baseline_balances.json").write_text(json.dumps({str(k): v for k, v in balances.items()}, indent=2))
    keys = await adapters.object_store.list_keys(settings.invoices_bucket, "invoices/")
    summary = {
        "provider": settings.cloud_provider,
        "erp": erp.counts(),
        "invoices_uploaded": uploaded,
        "invoice_objects": len(keys),
        "historical_postings": len(historical),
        "queue_depth": await adapters.queue.depth(settings.jobs_queue),
    }
    log.info("seed_complete", **summary)
    print(json.dumps(summary, indent=2))
    await adapters.ledger.close()
    store.close()
    erp.close()
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="use bundled fixtures only")
    parser.add_argument("--reset", action="store_true", help="delete local runtime databases before seeding")
    args = parser.parse_args()
    asyncio.run(seed(args.offline, args.reset))


if __name__ == "__main__":
    main()
