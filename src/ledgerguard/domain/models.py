"""Pydantic contracts and integer-cent helpers.

All monetary values are integer minor units (cents). Floats are rejected at validation time.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, model_validator

from ledgerguard.domain.exceptions import MonetaryTypeError


def ensure_cents(value: object) -> int:
    """Validate that a monetary value is a non-bool integer number of cents."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise MonetaryTypeError(f"monetary values must be integer cents, got {type(value).__name__}: {value!r}")
    return value


def _coerce_cents(value: object) -> object:
    if isinstance(value, float):
        raise ValueError("monetary values must be integer cents, never float")
    if isinstance(value, bool):
        raise ValueError("monetary values must be integer cents, never bool")
    if isinstance(value, str):
        if not value.lstrip("-").isdigit():
            raise ValueError("monetary strings must be integer cents")
        return int(value)
    return value


Cents = Annotated[int, BeforeValidator(_coerce_cents)]

NAMESPACE_LEDGERGUARD = uuid.uuid5(uuid.NAMESPACE_URL, "https://ledgerguard.local/namespace")

ACCOUNT_CASH = 1000
ACCOUNT_INPUT_TAX = 1350
ACCOUNT_AP_CONTROL = 2000
ACCOUNT_SALES_TAX = 2150
ACCOUNT_ACCRUED = 2200
ACCOUNT_HARDWARE = 6100
ACCOUNT_FREIGHT = 6120
ACCOUNT_CONSULTING = 6200

CHART_OF_ACCOUNTS: dict[int, str] = {
    ACCOUNT_CASH: "Cash / Clearing",
    ACCOUNT_INPUT_TAX: "Input Tax Recoverable",
    ACCOUNT_AP_CONTROL: "Accounts Payable Control",
    ACCOUNT_SALES_TAX: "Sales Tax Payable",
    ACCOUNT_ACCRUED: "Accrued Expenses",
    ACCOUNT_HARDWARE: "Hardware & IT Purchases",
    ACCOUNT_FREIGHT: "Freight & Shipping Expense",
    ACCOUNT_CONSULTING: "Professional & Consulting Fees",
}

# 2150 is a liability for tax collected on sales. Purchase sales tax is an asset (1350), not a debit to 2150.
ASSET_OR_EXPENSE_ACCOUNTS = frozenset(
    {ACCOUNT_CASH, ACCOUNT_INPUT_TAX, ACCOUNT_HARDWARE, ACCOUNT_FREIGHT, ACCOUNT_CONSULTING}
)


def deterministic_transfer_id(run_id: str, invoice_id: str, leg_idx: int, action: str) -> int:
    """Derive a deterministic 128-bit TigerBeetle transfer id.

    TigerBeetle treats the maximum uint128 value as reserved, so the UUID is masked to 127 bits and
    zero is bumped to one.
    """
    digest = uuid.uuid5(NAMESPACE_LEDGERGUARD, f"{run_id}:{invoice_id}:{leg_idx}:{action}").int
    value = digest & ((1 << 127) - 1)
    return value or 1


def format_usd(cents: int) -> str:
    """Render integer cents as a decimal dollar string without floating point."""
    ensure_cents(cents)
    sign = "-" if cents < 0 else ""
    whole, frac = divmod(abs(cents), 100)
    return f"{sign}{whole}.{frac:02d}"


class RunStatus(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    POSTED = "POSTED"
    SHADOW_POSTED = "SHADOW_POSTED"
    DUPLICATE_EXCEPTION = "DUPLICATE_EXCEPTION"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    REJECTED = "REJECTED"
    BLOCKED = "BLOCKED"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    FAILED = "FAILED"
    HALTED_CONTROL_TOTALS = "HALTED_CONTROL_TOTALS"


class ExecutionPath(StrEnum):
    FAST_PATH = "FAST_PATH"
    AGENT = "AGENT"
    HUMAN_REVIEW = "HUMAN_REVIEW"
    NONE = "NONE"


class InvoiceLine(BaseModel):
    model_config = ConfigDict(extra="forbid")

    line_no: int
    description: str
    quantity: int
    unit_price_cents: Cents
    amount_cents: Cents
    gl_account: int = ACCOUNT_HARDWARE


class InvoiceDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")

    invoice_id: str
    vendor_id: str
    po_id: str
    invoice_date: date
    currency: str = "USD"
    line_items: list[InvoiceLine]
    subtotal_cents: Cents
    tax_cents: Cents = 0
    freight_cents: Cents = 0
    total_cents: Cents
    raw_text_notes: str = ""
    scenario: str = ""
    label: str = ""

    @model_validator(mode="after")
    def _totals_consistent(self) -> InvoiceDocument:
        line_sum = sum(line.amount_cents for line in self.line_items)
        if line_sum != self.subtotal_cents:
            raise ValueError(f"line items sum {line_sum} does not equal subtotal {self.subtotal_cents}")
        if self.subtotal_cents + self.tax_cents + self.freight_cents != self.total_cents:
            raise ValueError("subtotal + tax + freight must equal total")
        return self


class JournalLine(BaseModel):
    model_config = ConfigDict(extra="forbid")

    account_code: int
    debit_cents: Cents = 0
    credit_cents: Cents = 0
    memo: str = ""

    @model_validator(mode="after")
    def _one_sided(self) -> JournalLine:
        if self.debit_cents < 0 or self.credit_cents < 0:
            raise ValueError("journal amounts must be non-negative")
        if (self.debit_cents == 0) == (self.credit_cents == 0):
            raise ValueError("a journal line must be exactly one of debit or credit")
        return self


class ProvenanceRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_type: Literal["PO", "GR", "GL", "VENDOR_POLICY", "INVOICE"]
    record_id: str
    excerpt: str


class AdjustingEntryDraft(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str
    run_id: str
    invoice_id: str
    lines: list[JournalLine]
    rationale: str
    provenance: list[ProvenanceRef]
    idempotency_key: str

    @property
    def total_debit_cents(self) -> int:
        return sum(line.debit_cents for line in self.lines)

    @property
    def total_credit_cents(self) -> int:
        return sum(line.credit_cents for line in self.lines)

    @property
    def amount_cents(self) -> int:
        return self.total_debit_cents


class ToolErrorEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    error_code: str
    message: str
    retryable: bool = False
    suggested_action: str = ""
    escalation_target: str | None = None
    status: int = 400


class LedgerLeg(BaseModel):
    """One TigerBeetle transfer leg derived from a balanced journal entry."""

    model_config = ConfigDict(extra="forbid")

    leg_idx: int
    debit_account: int
    credit_account: int
    amount_cents: Cents
    memo: str = ""


class TransferReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid")

    transfer_id: str
    status: str
    leg_idx: int = 0
    amount_cents: Cents = 0
    debit_account: int = 0
    credit_account: int = 0
    pending: bool = False
    timeout_seconds: int = 0
    timestamp_ns: int = 0
    expired: bool = False


class LLMToolCall(BaseModel):
    model_config = ConfigDict(extra="forbid")

    call_id: str
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class LLMResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model: str
    system: str
    content: str = ""
    tool_calls: list[LLMToolCall] = Field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    stop_reason: Literal["tool_use", "end_turn"] = "end_turn"


class QueueMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message_id: str
    receipt_handle: str
    queue_name: str
    payload: dict[str, Any]
    attributes: dict[str, str] = Field(default_factory=dict)
    receive_count: int = 1


class RouteDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    route: Literal["FAST_PATH", "EXCEPTION", "DUPLICATE_SUSPECT", "UNMATCHED"]
    reasons: list[str] = Field(default_factory=list)
    po_total_cents: Cents = 0
    gr_received_value_cents: Cents = 0
    variance_cents: Cents = 0
    expense_account: int = ACCOUNT_HARDWARE
    vendor_known: bool = False
    po_found: bool = False
    gr_found: bool = False
    duplicate_of: str | None = None
    latency_ms: int = 0


class VerifierResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    passed: bool
    checks: list[dict[str, Any]] = Field(default_factory=list)
    failures: list[str] = Field(default_factory=list)


class RunRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    run_id: str
    invoice_id: str
    cloud_provider: str
    status: str
    execution_path: str
    total_tokens: int = 0
    total_cost_usd: str = "0.000000"
    llm_calls: int = 0
    tool_calls: int = 0
    vendor_id: str = ""
    prompt_version: str = ""
    policy_version: str = ""
    prompt_sha256: str = ""
    policy_sha256: str = ""
    trace_id: str = ""
    outcome_json: str = "{}"
    created_at: str = ""
    updated_at: str = ""


def utcnow_iso() -> str:
    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
