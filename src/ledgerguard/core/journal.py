"""Journal entry helpers shared by the router, gateway, and agent. Integer cents only."""

from __future__ import annotations

import hashlib
from typing import Any

from ledgerguard.domain.models import InvoiceDocument, JournalLine, LedgerLeg


def fingerprint_lines(invoice: InvoiceDocument) -> str:
    parts = [
        f"{line.description}|{line.quantity}|{line.unit_price_cents}|{line.amount_cents}" for line in invoice.line_items
    ]
    return hashlib.sha256(";".join(parts).encode()).hexdigest()


def legs_from_lines(lines: list[JournalLine]) -> list[LedgerLeg]:
    """Turn a balanced journal entry into TigerBeetle transfer legs.

    Each debit is matched against credits in order, producing one transfer per (debit, credit) pairing.
    """
    debits: list[list[int | str]] = [
        [line.account_code, line.debit_cents, line.memo] for line in lines if line.debit_cents > 0
    ]
    credits: list[list[int | str]] = [
        [line.account_code, line.credit_cents, line.memo] for line in lines if line.credit_cents > 0
    ]
    legs: list[LedgerLeg] = []
    i = j = 0
    while i < len(debits) and j < len(credits):
        debit_left = int(debits[i][1])
        credit_left = int(credits[j][1])
        amount = min(debit_left, credit_left)
        if amount > 0:
            legs.append(
                LedgerLeg(
                    leg_idx=len(legs),
                    debit_account=int(debits[i][0]),
                    credit_account=int(credits[j][0]),
                    amount_cents=amount,
                    memo=str(debits[i][2]),
                )
            )
        debits[i][1] = debit_left - amount
        credits[j][1] = credit_left - amount
        if int(debits[i][1]) == 0:
            i += 1
        if int(credits[j][1]) == 0:
            j += 1
    return legs


def scale_lines(lines: list[JournalLine], approved_cents: int) -> list[JournalLine]:
    """Scale a balanced entry down to an approved amount using integer arithmetic.

    The last debit and last credit absorb rounding so the result stays balanced to the cent.
    """
    total = sum(line.debit_cents for line in lines)
    if total <= 0:
        raise ValueError("cannot scale an entry with zero total")
    if approved_cents > total:
        raise ValueError("approved amount cannot exceed the proposed amount")
    scaled: list[JournalLine] = []
    for line in lines:
        debit = (line.debit_cents * approved_cents) // total if line.debit_cents else 0
        credit = (line.credit_cents * approved_cents) // total if line.credit_cents else 0
        scaled.append(
            JournalLine(account_code=line.account_code, debit_cents=debit, credit_cents=credit, memo=line.memo)
        )
    debit_gap = approved_cents - sum(line.debit_cents for line in scaled)
    credit_gap = approved_cents - sum(line.credit_cents for line in scaled)
    for idx in range(len(scaled) - 1, -1, -1):
        if debit_gap and scaled[idx].debit_cents:
            scaled[idx] = scaled[idx].model_copy(update={"debit_cents": scaled[idx].debit_cents + debit_gap})
            debit_gap = 0
        if credit_gap and scaled[idx].credit_cents:
            scaled[idx] = scaled[idx].model_copy(update={"credit_cents": scaled[idx].credit_cents + credit_gap})
            credit_gap = 0
    return [line for line in scaled if line.debit_cents or line.credit_cents]


def legs_to_json(legs: list[LedgerLeg]) -> list[dict[str, Any]]:
    return [leg.model_dump() for leg in legs]
