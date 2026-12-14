-- LedgerGuard runtime schema, migration 001.
-- Portable SQL: the same DDL runs on SQLite today and maps to PostgreSQL (TEXT -> TEXT, INTEGER -> BIGINT) for
-- multi-replica deployments; see 003_postgres_compat.sql notes.
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    invoice_id TEXT NOT NULL,
    cloud_provider TEXT NOT NULL,
    status TEXT NOT NULL,
    execution_path TEXT NOT NULL,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    total_cost_usd TEXT NOT NULL DEFAULT '0.000000',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    llm_calls INTEGER NOT NULL DEFAULT 0,
    tool_calls INTEGER NOT NULL DEFAULT 0,
    vendor_id TEXT NOT NULL DEFAULT '',
    prompt_version TEXT NOT NULL DEFAULT '',
    policy_version TEXT NOT NULL DEFAULT '',
    prompt_sha256 TEXT NOT NULL DEFAULT '',
    policy_sha256 TEXT NOT NULL DEFAULT '',
    trace_id TEXT NOT NULL DEFAULT '',
    outcome_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    step_num INTEGER NOT NULL,
    node_name TEXT NOT NULL,
    state_json TEXT NOT NULL,
    pending_tb_transfer_ids_json TEXT NOT NULL DEFAULT '[]',
    human_override_json TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    tool_name TEXT,
    decision TEXT NOT NULL,
    payload_redacted_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runs_invoice ON runs(invoice_id);
CREATE INDEX IF NOT EXISTS idx_runs_status ON runs(status);
CREATE INDEX IF NOT EXISTS idx_checkpoints_run ON checkpoints(run_id, step_num);
CREATE INDEX IF NOT EXISTS idx_audit_run ON audit_events(run_id, created_at);
