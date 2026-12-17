-- Migration 004: EdDSA session tokens are bound to a run by a recorded jti.
-- Verifiers check this row and hold only the public key. The private key never lives here.
CREATE TABLE IF NOT EXISTS session_tokens (
    jti TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_session_tokens_run ON session_tokens(run_id);
