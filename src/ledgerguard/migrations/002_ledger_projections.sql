-- Migration 002: ledger projections used for duplicate detection, control totals, and idempotency bookkeeping.
CREATE TABLE IF NOT EXISTS postings (
    posting_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    invoice_id TEXT NOT NULL,
    vendor_id TEXT NOT NULL,
    po_id TEXT NOT NULL,
    voucher_id TEXT NOT NULL,
    transfer_ids_json TEXT NOT NULL,
    legs_json TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    line_fingerprint TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    posted_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS duplicate_exceptions (
    exception_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    invoice_id TEXT NOT NULL,
    original_invoice_id TEXT NOT NULL,
    original_voucher_id TEXT NOT NULL,
    provenance_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vendor_spend (
    vendor_id TEXT NOT NULL,
    hour_bucket TEXT NOT NULL,
    day_bucket TEXT NOT NULL,
    tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd_micros INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (vendor_id, hour_bucket)
);

CREATE TABLE IF NOT EXISTS processed_messages (
    dedup_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    processed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS drafts (
    draft_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    invoice_id TEXT NOT NULL,
    draft_json TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    verifier_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS control_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_postings_vendor ON postings(vendor_id, po_id);
CREATE INDEX IF NOT EXISTS idx_postings_invoice ON postings(invoice_id);
