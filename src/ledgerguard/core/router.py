"""Deterministic DuckDB 3-way match router (Invoice vs Purchase Order vs Goods Receipt)."""

from __future__ import annotations

import time

from ledgerguard.config import Settings, get_settings
from ledgerguard.core.checkpointer import RuntimeStore
from ledgerguard.core.erp import ERPStore
from ledgerguard.core.journal import fingerprint_lines
from ledgerguard.domain.models import InvoiceDocument, RouteDecision
from ledgerguard.telemetry import FAST_PATH_LATENCY, span


class ThreeWayMatchRouter:
    def __init__(self, erp: ERPStore, store: RuntimeStore, settings: Settings | None = None) -> None:
        self.erp = erp
        self.store = store
        self.settings = settings or get_settings()

    def route(self, invoice: InvoiceDocument) -> RouteDecision:
        start = time.perf_counter()
        with span("router.three_way_match", {"invoice.id": invoice.invoice_id}):
            decision = self._route(invoice)
        decision.latency_ms = int((time.perf_counter() - start) * 1000)
        if decision.route == "FAST_PATH":
            FAST_PATH_LATENCY.observe(time.perf_counter() - start)
        return decision

    def _route(self, invoice: InvoiceDocument) -> RouteDecision:
        tolerance = self.settings.match_tolerance_cents
        reasons: list[str] = []
        vendor = self.erp.vendor(invoice.vendor_id)
        po = self.erp.purchase_order(invoice.po_id)
        decision = RouteDecision(route="EXCEPTION", vendor_known=vendor is not None, po_found=po is not None)
        if vendor is None:
            decision.route = "UNMATCHED"
            decision.reasons = ["vendor not found"]
            return decision
        if vendor.get("status") != "ACTIVE":
            decision.route = "UNMATCHED"
            decision.reasons = [f"vendor status {vendor.get('status')}"]
            return decision
        if po is None or po["vendor_id"] != invoice.vendor_id:
            decision.route = "UNMATCHED"
            decision.reasons = ["purchase order not found for vendor"]
            return decision
        decision.po_total_cents = int(po["total_cents"])
        decision.expense_account = int(po["expense_account"])

        # Duplicate suspicion: an already-posted invoice for the same vendor, PO and line items.
        fingerprint = fingerprint_lines(invoice)
        for prior in self.store.historical_postings(invoice.vendor_id, invoice.po_id):
            if prior["invoice_id"] != invoice.invoice_id and prior["line_fingerprint"] == fingerprint:
                decision.route = "DUPLICATE_SUSPECT"
                decision.duplicate_of = str(prior["invoice_id"])
                decision.reasons = [f"line items match posted invoice {prior['invoice_id']}"]
                decision.variance_cents = invoice.total_cents - int(po["total_cents"])
                return decision
            if prior["invoice_id"] != invoice.invoice_id and int(prior["amount_cents"]) == invoice.total_cents:
                decision.route = "DUPLICATE_SUSPECT"
                decision.duplicate_of = str(prior["invoice_id"])
                decision.reasons = [f"amount matches posted invoice {prior['invoice_id']}"]
                decision.variance_cents = invoice.total_cents - int(po["total_cents"])
                return decision

        receipts = self.erp.goods_receipts(invoice.po_id)
        decision.gr_found = bool(receipts)
        received_qty = sum(int(r["quantity_received"]) for r in receipts)
        received_value = sum(int(r["received_value_cents"]) for r in receipts)
        decision.gr_received_value_cents = received_value
        invoice_qty = sum(line.quantity for line in invoice.line_items)
        variance = invoice.total_cents - int(po["total_cents"])
        decision.variance_cents = variance

        if not receipts:
            reasons.append("no goods receipt recorded")
        if invoice_qty != int(po["quantity"]):
            reasons.append(f"invoice quantity {invoice_qty} differs from PO quantity {po['quantity']}")
        if receipts and received_qty < invoice_qty:
            reasons.append(f"goods receipt quantity {received_qty} short of invoiced {invoice_qty}")
        for line in invoice.line_items:
            if abs(line.unit_price_cents - int(po["unit_price_cents"])) > tolerance and line.gl_account == int(
                po["expense_account"]
            ):
                reasons.append(f"line {line.line_no} unit price differs from PO")
                break
        if abs(invoice.subtotal_cents - int(po["total_cents"])) > tolerance:
            reasons.append(
                f"invoice subtotal differs from PO total by {invoice.subtotal_cents - int(po['total_cents'])} cents"
            )
        if receipts and abs(received_value - int(po["total_cents"])) > tolerance:
            reasons.append("goods receipt value differs from PO total")
        if abs(variance) > tolerance:
            reasons.append(f"invoice total differs from PO total by {variance} cents")
        if invoice.currency != "USD":
            reasons.append(f"unsupported currency {invoice.currency}")

        decision.reasons = reasons
        decision.route = "FAST_PATH" if not reasons else "EXCEPTION"
        return decision
