# Production Readiness Checklist — LedgerGuard

Every item must be verified before enabling `EXECUTION_MODE=active` in production.

## Identity & Access
- [ ] Replace `LOCAL_JWT_SIGNING_KEY` with an asymmetric Ed25519 private key stored in AWS Secrets Manager / Azure Key Vault / GCP Secret Manager; keep private key off verifier/gateway hosts.
- [ ] Enable `REQUIRE_APPROVER_TOKEN=true` and bind `/runs/{run_id}/resume` to enterprise OIDC/SSO identities holding `approvals:grant`.
- [ ] Deploy SPIRE / workload identity (`spiffe://ledgerguard.prod/ns/agents/sa/...`) and validate trust domains across all delegated agents.
- [ ] Restrict FastAPI `/runs`, `/invoices`, `/security/events`, `/ledger/balances`, and `/metrics` behind authenticated ingress + mTLS.

## Runtime Policy & Guardrails
- [ ] Verify `policies/tool-allowlist.yaml` sets `default_action: deny`, `autonomy_level: 2`, `kill_switch: false`, and explicit `allowed_models`.
- [ ] Verify `policies/human-approval-policy.yaml` sets `amount_cents_at_or_above: 50000`, `timeout_seconds: 86400`, `on_timeout: deny`.
- [ ] Verify `policies/delegation-policy.yaml` preserves all 5 boolean invariants as `true` with `max_depth: 3` and `max_ttl_seconds: 900`.
- [ ] Verify `policies/data-classification.yaml` enforces `model_export: false` for `confidential` and `restricted` tiers.
- [ ] Confirm `ExecutionSandbox` allowlist remains empty (`frozenset()`) unless an explicitly audited binary is required.
- [ ] Deploy `runtime/model-gateway/agentgateway.yaml` with provisioned TLS certificates and outbound egress allowlist to Anthropic/Bedrock/Vertex only.

## Data, Ledger & Observability
- [ ] Enable real cloud WORM retention locks (S3 Object Lock Compliance mode / Azure Immutable Blob / GCP Bucket Lock) on the 7-year audit bucket.
- [ ] Migrate `RuntimeStore` from single-node SQLite to PostgreSQL (`003_postgres_compat.sql` + `005_audit_hash_chain.sql`) for multi-replica HA.
- [ ] Verify `GET /security/audit/verify` returns `{"sqlite_chain_valid": true, "control_plane_chain_valid": true}`.
- [ ] Confirm `make reconcile-totals` runs on schedule and triggers `posting_halted=true` on any TigerBeetle variance.

## Release Gate & Security Verification
- [ ] `make test` passes (unit, integration, and `security-tests/test_adversarial.py`).
- [ ] `make check-security` passes (Ruff, mypy strict, Bandit zero medium/high, pip-audit triaged).
- [ ] `make gate` (`eas-gate gate --root .`) passes with zero missing required files or policy errors.
- [ ] `opa check` and `opa test` pass on `policies/agent-authorization.rego`.
- [ ] `evidence/` artifacts (`architecture-inventory.md`, `risk-classification.md`, `threat-model.md`, `control-design.md`, `verification.md`, `security-evidence.md`) are current for this release.
