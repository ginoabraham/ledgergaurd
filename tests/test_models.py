from __future__ import annotations

import pytest
from pydantic import ValidationError

from ledgerguard.domain.exceptions import MonetaryTypeError
from ledgerguard.domain.models import (
    InvoiceDocument,
    JournalLine,
    deterministic_transfer_id,
    ensure_cents,
    format_usd,
)
from ledgerguard.seed_data import SAMPLE_INVOICES


def test_sample_invoices_validate() -> None:
    assert len(SAMPLE_INVOICES) == 15
    for raw in SAMPLE_INVOICES:
        invoice = InvoiceDocument(**raw)
        assert invoice.total_cents == invoice.subtotal_cents + invoice.tax_cents + invoice.freight_cents


def test_float_money_rejected() -> None:
    raw = dict(SAMPLE_INVOICES[0])
    raw["total_cents"] = float(raw["total_cents"]) + 0.5
    with pytest.raises(ValidationError):
        InvoiceDocument(**raw)
    with pytest.raises(MonetaryTypeError):
        ensure_cents(1.5)
    with pytest.raises(MonetaryTypeError):
        ensure_cents(True)


def test_journal_line_one_sided() -> None:
    with pytest.raises(ValidationError):
        JournalLine(account_code=2000, debit_cents=5, credit_cents=5)
    with pytest.raises(ValidationError):
        JournalLine(account_code=2000, debit_cents=0, credit_cents=0)
    with pytest.raises(ValidationError):
        JournalLine(account_code=2000, debit_cents=-1, credit_cents=0)


def test_transfer_ids_are_deterministic_uint127() -> None:
    a = deterministic_transfer_id("run", "INV", 0, "fast")
    b = deterministic_transfer_id("run", "INV", 0, "fast")
    c = deterministic_transfer_id("run", "INV", 1, "fast")
    assert a == b != c
    assert 0 < a < 2**127


def test_format_usd_without_floats() -> None:
    assert format_usd(14250) == "142.50"
    assert format_usd(5) == "0.05"
    assert format_usd(-230000) == "-2300.00"
