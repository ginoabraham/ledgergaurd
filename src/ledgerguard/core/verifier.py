"""Independent deterministic verifier: balance, account validity, integer cents, and provenance."""

from __future__ import annotations

from typing import Any

from ledgerguard.core.erp import ERPStore
from ledgerguard.domain.models import CHART_OF_ACCOUNTS, AdjustingEntryDraft, InvoiceDocument, VerifierResult
from ledgerguard.telemetry import VERIFIER_FAILURES, span


class EntryVerifier:
    def __init__(self, erp: ERPStore, allowed_accounts: frozenset[int] | None = None) -> None:
        self.erp = erp
        self.allowed_accounts = allowed_accounts or frozenset(CHART_OF_ACCOUNTS)

    def verify(
        self,
        draft: AdjustingEntryDraft,
        invoice: InvoiceDocument,
        *,
        expected_amount_cents: int | None = None,
        route_context: dict[str, Any] | None = None,
    ) -> VerifierResult:
        checks: list[dict[str, Any]] = []
        failures: list[str] = []

        def record(name: str, ok: bool, detail: str = "") -> None:
            checks.append({"check": name, "passed": ok, "detail": detail})
            if not ok:
                failures.append(name)
                VERIFIER_FAILURES.labels(check=name).inc()

        with span("verifier.verify", {"invoice.id": invoice.invoice_id, "draft.id": draft.draft_id}):
            record("non_empty", bool(draft.lines), f"{len(draft.lines)} lines")

            integer_ok = all(
                isinstance(line.debit_cents, int)
                and isinstance(line.credit_cents, int)
                and not isinstance(line.debit_cents, bool)
                and line.debit_cents >= 0
                and line.credit_cents >= 0
                for line in draft.lines
            )
            record("integer_cents", integer_ok)

            debits = sum(line.debit_cents for line in draft.lines)
            credits = sum(line.credit_cents for line in draft.lines)
            record("balanced", debits == credits and debits > 0, f"debits={debits} credits={credits}")

            accounts_ok = all(line.account_code in self.allowed_accounts for line in draft.lines)
            record("accounts_valid", accounts_ok, ",".join(str(line.account_code) for line in draft.lines))

            if expected_amount_cents is not None:
                record("amount_matches_variance", debits == expected_amount_cents, f"expected {expected_amount_cents}")

            record("invoice_binding", draft.invoice_id == invoice.invoice_id)

            provenance_ok = bool(draft.provenance)
            provenance_detail: list[str] = []
            for ref in draft.provenance:
                if not ref.record_id or not ref.excerpt:
                    provenance_ok = False
                    provenance_detail.append(f"{ref.source_type}:{ref.record_id} incomplete")
                    continue
                if ref.source_type == "PO":
                    if ref.record_id != invoice.po_id or self.erp.purchase_order(ref.record_id) is None:
                        provenance_ok = False
                        provenance_detail.append(f"PO {ref.record_id} not linked to invoice")
                elif ref.source_type == "GR":
                    if ref.record_id != invoice.po_id or not self.erp.goods_receipts(ref.record_id):
                        provenance_ok = False
                        provenance_detail.append(f"GR for {ref.record_id} missing")
                elif ref.source_type == "INVOICE":
                    if ref.record_id != invoice.invoice_id:
                        provenance_ok = False
                        provenance_detail.append(f"INVOICE {ref.record_id} is not this invoice")
                elif ref.source_type == "VENDOR_POLICY":
                    if ref.record_id != invoice.vendor_id or self.erp.vendor_policy(ref.record_id) is None:
                        provenance_ok = False
                        provenance_detail.append(f"policy for {ref.record_id} missing")
                elif ref.source_type == "GL":
                    if not ref.record_id.isdigit() or int(ref.record_id) not in CHART_OF_ACCOUNTS:
                        provenance_ok = False
                        provenance_detail.append(f"GL {ref.record_id} unknown")
            source_types = {ref.source_type for ref in draft.provenance}
            if "PO" not in source_types or "INVOICE" not in source_types:
                provenance_ok = False
                provenance_detail.append("provenance must cite the PO and the invoice")
            record("provenance_valid", provenance_ok, "; ".join(provenance_detail))

            record("rationale_present", bool(draft.rationale.strip()))

        return VerifierResult(passed=not failures, checks=checks, failures=failures)
