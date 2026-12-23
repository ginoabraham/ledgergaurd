from __future__ import annotations

from pathlib import Path

from ledgerguard.core.erp import ERPStore
from ledgerguard.core.journal import legs_from_lines, scale_lines
from ledgerguard.core.verifier import EntryVerifier
from ledgerguard.domain.models import AdjustingEntryDraft, InvoiceDocument, JournalLine, ProvenanceRef
from ledgerguard.seed_data import ERP_SEED, SAMPLE_INVOICES


def _draft(lines: list[JournalLine], provenance: list[ProvenanceRef] | None = None) -> AdjustingEntryDraft:
    return AdjustingEntryDraft(
        draft_id="d1",
        run_id="r1",
        invoice_id="INV-2026-5101",
        lines=lines,
        rationale="freight and tax",
        provenance=provenance
        if provenance is not None
        else [
            ProvenanceRef(source_type="PO", record_id="PO-77010", excerpt="po"),
            ProvenanceRef(source_type="INVOICE", record_id="INV-2026-5101", excerpt="inv"),
        ],
        idempotency_key="k",
    )


def _invoice() -> InvoiceDocument:
    return InvoiceDocument(**next(i for i in SAMPLE_INVOICES if i["invoice_id"] == "INV-2026-5101"))


def test_verifier_accepts_balanced_entry(tmp_path: Path) -> None:
    erp = ERPStore(str(tmp_path / "erp.duckdb"))
    erp.load_seed(ERP_SEED)
    lines = [
        JournalLine(account_code=6120, debit_cents=10_000, credit_cents=0, memo="freight"),
        JournalLine(account_code=1350, debit_cents=4_250, credit_cents=0, memo="input tax"),
        JournalLine(account_code=2000, debit_cents=0, credit_cents=14_250, memo="ap"),
    ]
    result = EntryVerifier(erp).verify(_draft(lines), _invoice(), expected_amount_cents=14_250)
    assert result.passed, result.failures
    legs = legs_from_lines(lines)
    assert sum(leg.amount_cents for leg in legs) == 14_250
    assert [(leg.debit_account, leg.credit_account, leg.amount_cents) for leg in legs] == [
        (6120, 2000, 10_000),
        (1350, 2000, 4_250),
    ]
    erp.close()


def test_verifier_rejects_unbalanced_missing_provenance_and_unknown_account(tmp_path: Path) -> None:
    erp = ERPStore(str(tmp_path / "erp.duckdb"))
    erp.load_seed(ERP_SEED)
    verifier = EntryVerifier(erp)
    unbalanced = [
        JournalLine(account_code=6120, debit_cents=10_000, credit_cents=0),
        JournalLine(account_code=2000, debit_cents=0, credit_cents=9_999),
    ]
    assert "balanced" in verifier.verify(_draft(unbalanced), _invoice()).failures
    balanced = [
        JournalLine(account_code=6120, debit_cents=10_000, credit_cents=0),
        JournalLine(account_code=2000, debit_cents=0, credit_cents=10_000),
    ]
    assert "provenance_valid" in verifier.verify(_draft(balanced, []), _invoice()).failures
    bad_ref = [
        ProvenanceRef(source_type="PO", record_id="PO-OTHER", excerpt="x"),
        ProvenanceRef(source_type="INVOICE", record_id="INV-2026-5101", excerpt="y"),
    ]
    assert "provenance_valid" in verifier.verify(_draft(balanced, bad_ref), _invoice()).failures
    unknown = [
        JournalLine(account_code=9999, debit_cents=10_000, credit_cents=0),
        JournalLine(account_code=2000, debit_cents=0, credit_cents=10_000),
    ]
    assert "accounts_valid" in verifier.verify(_draft(unknown), _invoice()).failures
    assert (
        "amount_matches_variance"
        in verifier.verify(_draft(balanced), _invoice(), expected_amount_cents=14_250).failures
    )
    erp.close()


def test_scale_lines_preserves_balance() -> None:
    lines = [
        JournalLine(account_code=6200, debit_cents=460_000, credit_cents=0),
        JournalLine(account_code=2200, debit_cents=0, credit_cents=460_000),
    ]
    scaled = scale_lines(lines, 230_000)
    assert sum(line.debit_cents for line in scaled) == sum(line.credit_cents for line in scaled) == 230_000
    odd = [
        JournalLine(account_code=6120, debit_cents=333, credit_cents=0),
        JournalLine(account_code=1350, debit_cents=667, credit_cents=0),
        JournalLine(account_code=2000, debit_cents=0, credit_cents=1_000),
    ]
    scaled_odd = scale_lines(odd, 501)
    assert sum(line.debit_cents for line in scaled_odd) == sum(line.credit_cents for line in scaled_odd) == 501
