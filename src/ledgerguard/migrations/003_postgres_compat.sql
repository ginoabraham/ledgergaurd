-- Migration 003: PostgreSQL compatibility notes for horizontally scaled multi-replica deployments.
-- The runtime DDL in 001 and 002 is written in the common subset of SQLite and PostgreSQL. When migrating:
--   * Replace the SQLite connection with an asyncpg/psycopg pool guarded by the same RuntimeStore interface.
--   * INTEGER columns holding TigerBeetle amounts stay BIGINT; transfer ids are stored as TEXT (uint128 exceeds BIGINT).
--   * `INSERT OR REPLACE` statements map to `INSERT ... ON CONFLICT (...) DO UPDATE`.
--   * WAL pragmas are SQLite-specific and are skipped on PostgreSQL.
-- This file records the migration path and applies a marker row so tooling can verify the path was reviewed.
INSERT OR REPLACE INTO control_state(key, value, updated_at) VALUES ('postgres_migration_path', 'documented', strftime('%Y-%m-%dT%H:%M:%SZ', 'now'));
