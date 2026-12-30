-- Migration 005: tamper-evident SHA-256 hash chain on audit_events and delegation metadata on session_tokens.
ALTER TABLE audit_events ADD COLUMN prev_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_events ADD COLUMN event_hash TEXT NOT NULL DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN parent_jti TEXT NOT NULL DEFAULT '';
ALTER TABLE session_tokens ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'tenant-default';
ALTER TABLE session_tokens ADD COLUMN spiffe_id TEXT NOT NULL DEFAULT '';
ALTER TABLE session_tokens ADD COLUMN delegation_depth INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_session_tokens_parent ON session_tokens(parent_jti);
