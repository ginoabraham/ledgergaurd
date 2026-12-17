# ADR 001: Hexagonal multi-cloud architecture with a TigerBeetle ledger

## Status

Accepted.

## Context

LedgerGuard reconciles month-end accounts payable invoices across three cloud providers. The business
rules (3-way match, policy limits, verification, idempotent posting) must behave identically on AWS,
Azure, and GCP, and must be testable locally against emulators without cloud spend.

## Decision

- Business logic lives in `domain/`, `core/`, and `ports/`. It depends only on `typing.Protocol`
  interfaces: `ObjectStorePort`, `MessageQueuePort`, `SecretStorePort`, `LedgerPort`, `LLMPort`, and
  `TelemetryPort`.
- Cloud SDK imports (`boto3`, `azure.*`, `google.*`) are confined to `adapters/aws`, `adapters/azure`,
  and `adapters/gcp`. `adapters/factory.py` selects the implementation from `CLOUD_PROVIDER` and binds
  emulator endpoints when `EMULATOR_MODE=true`. An AST test in `evals/test_cloud_parity.py` enforces the
  boundary.
- TigerBeetle is the system of record for money movement on every cloud. Multi-line journal entries are
  submitted as `LINKED` transfer batches. Approvals use two-phase `PENDING` transfers with a timeout of
  86400 seconds, matching the 24-hour approval SLA. Expiry releases the hold. The run stays
  `AWAITING_APPROVAL` until a reviewer acts; resume then posts or rejects, and an already-released hold
  is not a failure. Transfer ids are deterministic 128-bit values derived from `uuid5`, so retries after
  a timeout return `exists` and never double-post.
- SQLite in WAL mode stores run state, checkpoints, drafts, and audit events. DuckDB holds ERP reference
  data used by the deterministic router.
- The FastMCP policy gateway is the only path from the agent to the ledger. It validates a short-lived
  EdDSA session JWT on every call. The signer holds the Ed25519 private key; the gateway holds only the
  public key and checks a `jti` recorded for that run. The token also carries scopes and amount limits.
- Monetary values are integer cents end to end; costs are integer micro-dollars.

## Consequences

- Adding a cloud means adding one adapter package and one factory branch.
- The runtime database schema is written in the SQL subset shared by SQLite and PostgreSQL; migration
  `003_postgres_compat.sql` documents the path to PostgreSQL for multi-replica deployments.
- TigerBeetle must be reachable from every deployment; it is the one stateful dependency shared by all
  three clouds.
