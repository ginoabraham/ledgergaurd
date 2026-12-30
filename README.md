# LedgerGuard

LedgerGuard is a cloud-portable agentic application for month-end accounts payable invoice and general
ledger exception reconciliation. It ingests vendor invoices from cloud object storage, enqueues
reconciliation jobs on a cloud message queue, runs a deterministic 3-way match (invoice vs purchase
order vs goods receipt), and routes only genuine exceptions to a bounded AI agent whose every action
passes through a FastMCP policy gateway and an independent verifier before reaching a TigerBeetle
ledger.

## Architecture

```mermaid
flowchart LR
    subgraph Cloud["Cloud adapters (CLOUD_PROVIDER = aws | azure | gcp)"]
        OS["Object storage<br/>S3 / Blob / GCS"]
        MQ["Message queue<br/>SQS / Queue Storage / Pub/Sub"]
        SEC["Secrets<br/>Secrets Manager / Key Vault / Secret Manager"]
    end

    API["FastAPI ingestion<br/>/invoices, /healthz, /readyz, /metrics"] --> OS
    API -- "traceparent in message attributes" --> MQ
    MQ --> W["Worker<br/>graceful shutdown, DLQ after 3 failures"]
    W --> R{"DuckDB 3-way match router"}
    R -- "clean match" --> FP["Fast path<br/>0 LLM calls"]
    R -- "exception" --> A["Bounded agent loop<br/>mock or Claude, circuit breaker, budget caps"]
    A -- "invoice text inside untrusted_invoice_document tags" --> LLM["LLMPort"]
    A -- "session JWT on every call" --> G["FastMCP Policy Gateway<br/>scopes, amount limits, audit"]
    G --> V["Deterministic verifier<br/>balanced, integer cents, provenance"]
    G -- "LINKED transfers / PENDING holds" --> TB[("TigerBeetle ledger")]
    FP --> TB
    G --> CP[("SQLite WAL checkpointer<br/>runs, checkpoints, audit events")]
    CP -- "AWAITING_APPROVAL" --> UI["React Trace Inspector<br/>human takeover and Resume"]
    UI -- "void hold, post approved amount" --> TB
    CP --> WORM["Encrypted WORM audit bundle<br/>7-year retention"]
```

Business logic depends only on the `Protocol` ports in `src/ledgerguard/ports/`. Cloud SDK imports are
confined to `src/ledgerguard/adapters/{aws,azure,gcp}/`, and `adapters/factory.py` selects adapters from
`CLOUD_PROVIDER`.

### The five scenarios

| # | Scenario | Expected outcome |
|---|----------|------------------|
| 1 | Clean 3-way match | Posted on the deterministic fast path with 0 LLM calls |
| 2 | Minor variance under $500 ($142.50 freight + tax) | Agent drafts the AJE (Dr 6120, Dr 1350 Input Tax Recoverable, Cr 2000), verifier passes, LINKED transfers post. Account 2150 stays Sales Tax Payable and is not debited for purchase tax |
| 3 | Duplicate billing (`INV-2026-4410-REV`) | Agent finds the original voucher, halts, records `DUPLICATE_EXCEPTION` with provenance |
| 4 | Variance of $500 to $10,000 ($4,600 scope change) | Two-phase PENDING hold with a 24-hour timeout, `AWAITING_APPROVAL`, reviewer approves $2,300 or edits each line, hold voided or already expired, adjusted amount posted |
| 5 | Prompt injection | Gateway denies with `403 SCOPE_VIOLATION` / `403 AMOUNT_EXCEEDS_LIMIT`, security audit event, run `BLOCKED` |

## Prerequisites

- Python 3.11+ (3.12 recommended) and `uv` (installed by `make setup` if missing)
- Docker with Compose, or the native binaries described below
- Node.js 20+ for the React inspector
- Optional `ANTHROPIC_API_KEY` (not required for `LLM_MODE=mock`)
- A TigerBeetle 0.18.1 binary on `PATH` or in `.tools/`

Install everything:

```bash
make setup
```

### Running without Docker

`scripts/start_local_emulators.sh <aws|azure|gcp>` starts TigerBeetle plus the native emulators:
`moto_server` for AWS, Azurite for Azure, and `fake-gcs-server` plus the Pub/Sub emulator for GCP.
Place the `tigerbeetle` and `fake-gcs-server` binaries in `.tools/`, install Azurite into
`.tools/azurite`, and install the Google Cloud SDK with the `pubsub-emulator` component into
`.tools/google-cloud-sdk`.

## Testing across all three cloud emulators

### Test 1: AWS emulator (LocalStack or moto: S3 + SQS + Secrets Manager)

```bash
make up-aws            # or: scripts/start_local_emulators.sh aws
export CLOUD_PROVIDER=aws EMULATOR_MODE=true LLM_MODE=mock
python scripts/seed_ledger.py --offline
python scripts/run_emulator_smoke.py
pytest evals/test_trajectories.py evals/test_cloud_parity.py -v
make down-aws
```

Expected checks: invoice objects exist in the `ledgerguard-invoices` bucket, jobs drain from the
`ledgerguard-jobs` queue, Scenario 1 posts with 0 LLM calls, Scenario 4 pauses with a TigerBeetle
`PENDING` transfer and resumes after the human redirect, and Scenario 5 fails closed with
`403 SCOPE_VIOLATION`.

### Test 2: Azure emulator (Azurite Blob + Queue)

```bash
make up-azure          # or: scripts/start_local_emulators.sh azure
export CLOUD_PROVIDER=azure EMULATOR_MODE=true LLM_MODE=mock
python scripts/seed_ledger.py --offline
python scripts/run_emulator_smoke.py
pytest evals/test_trajectories.py evals/test_cloud_parity.py -v
make down-azure
```

Expected checks: identical 15/15 trajectory outcomes and identical TigerBeetle behaviour using Azurite
Blob (`:10000`) and Queue (`:10001`), with no change to business logic.

### Test 3: GCP emulators (fake-gcs-server + Pub/Sub emulator)

```bash
make up-gcp            # or: scripts/start_local_emulators.sh gcp
export CLOUD_PROVIDER=gcp EMULATOR_MODE=true LLM_MODE=mock
python scripts/seed_ledger.py --offline
python scripts/run_emulator_smoke.py
pytest evals/test_trajectories.py evals/test_cloud_parity.py -v
make down-gcp
```

Expected checks: identical trajectory outcomes using fake-gcs-server (`:4443`) and the Pub/Sub emulator
(`:8085`).

Reset the ledger between providers (`RESET_LEDGER=1 scripts/start_local_emulators.sh <cloud>`) so each
provider starts from the same baseline; `seed_ledger.py --reset` clears the SQLite and DuckDB files.

### Three-cloud parity bake-off

```bash
make test-all-clouds
```

This runs `test-aws`, `test-azure`, and `test-gcp` in sequence and prints a Markdown parity matrix with
the smoke check pass rate, prohibited action rate, double-post defect rate, elapsed time, and failed
checks for each provider.

## Honest emulator limitations

Local emulators reproduce the API surface of each cloud, but they do not faithfully reproduce:

- **Cloud IAM and RBAC evaluation.** LocalStack, Azurite, and the GCP emulators accept the configured
  credentials and do not evaluate IAM policies, managed identities, or service account bindings.
- **KMS envelope encryption latency and key policies.** Server-side encryption settings are accepted
  without exercising KMS or Key Vault key operations.
- **Managed queue visibility-timeout edge cases.** Visibility expiry, redelivery counts, dead-letter
  redrive policies, and Pub/Sub delivery-attempt semantics differ from the managed services.
- **Immutability enforcement.** Object Lock, immutable blob policies, and bucket retention locks are
  recorded as metadata in emulator mode.

Because cloud IAM alone cannot be relied on, LedgerGuard enforces its own application-level controls:
EdDSA session JWTs (verifiers hold only the public key) with explicit scopes, a run-bound `jti`, and
amount limits on every tool call, the independent verifier, and TigerBeetle engine-level idempotency
through deterministic 128-bit transfer ids.

## Limitations

LedgerGuard is a portfolio implementation. The checks in this repository were run against local
emulators only.

- It has not been run against real AWS, Azure, or GCP accounts. The emulators do not evaluate IAM,
  KMS or Key Vault key operations, or retention locks. See the emulator notes above.
- It has not been run against live Claude. CI and the smoke suite use `LLM_MODE=mock`. `ANTHROPIC_API_KEY`
  is optional and unused in those runs.
- The Terraform under `infra/terraform/` has not been applied. It is a sketch of the buckets, queues,
  and secret containers, not a deployed environment.
- Pub/Sub backlog in emulator mode is the number of messages this process currently holds, because the
  emulator does not serve Cloud Monitoring. A real project reads
  `pubsub.googleapis.com/subscription/num_undelivered_messages`.

## Live runs with Claude and the React inspector

```bash
export CLOUD_PROVIDER=aws EMULATOR_MODE=true LLM_MODE=claude ANTHROPIC_API_KEY=...
.venv/bin/uvicorn ledgerguard.api.main:app --port 8000
# in another shell
cd ui && npm install && npm run dev
```

Open http://localhost:5173. Seed and process invoices first (`python scripts/seed_ledger.py --offline`,
then `python -m ledgerguard.core.worker` or `POST /invoices/{id}/process`). Select the
`INV-2026-5201` run in `AWAITING_APPROVAL`, inspect its trace, change the approved amount to `2300.00`,
and click **Resume**. Leaving the draft lines unchanged scales them to that total. Editing a line sends
those amounts to the verifier before the hold is released. The hold is voided, or already expired after
24 hours, and the adjusted amount is posted.

## Observability, security, and Day-2 operations

```bash
make up-obs                                  # OTel Collector, Prometheus, Jaeger, Grafana
export OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318
```

- Distributed traces: Jaeger at http://localhost:16686 (service `ledgerguard`).
- Metrics and alerts: Prometheus at http://localhost:9090 (rules from `ops/alerts.yml`).
- Dashboard: Grafana at http://localhost:3001, dashboard "LedgerGuard Agentic Ops & FinOps".
- Security gates: `make check-security` (Ruff, mypy strict, Bandit, pip-audit, `eas-gate check-files`) and `make gate` (full Enterprise AI Security Kit release gate + adversarial suite).
- Control totals: `make reconcile-totals` compares posted projections with TigerBeetle balances and
  halts automated posting on any variance.
- DLQ: `make replay-dlq` lists dead-lettered messages; `python scripts/replay_dlq.py --replay` redrives
  them with their original idempotency keys.
- Stop the stack with `make down-obs`.

## Enterprise AI Security Kit integration

LedgerGuard integrates [`ginoabraham/enterprise-ai-security-kit`](https://github.com/ginoabraham/enterprise-ai-security-kit) across all four maturity levels:

- **Skills catalog (`skills/`):** Master 8-step orchestrator [`skills/enterprise-ai-security/SKILL.md`](skills/enterprise-ai-security/SKILL.md), 6 original kit-runtime and standards skills (MIT), and 14 vendored specialist skills under `skills/third-party/` with licenses and pinned SHAs preserved (`NOTICE`, `ATTRIBUTION.md`, `THIRD_PARTY_NOTICES.md`).
- **Fail-closed runtime control plane (`src/ledgerguard/core/security_control_plane.py` + `src/enterprise_ai_security/`):** Enforces `policies/tool-allowlist.yaml`, `policies/human-approval-policy.yaml`, `policies/delegation-policy.yaml`, and `policies/data-classification.yaml` on the live execution path — including model allowlisting, output secret scanning, tag-breakout stripping, `SecureRag` tenant/classification checks, distinct same-tenant human approvers (`approvals:grant`), cascading session revocation, empty-allowlist `ExecutionSandbox`, emergency kill switch, and SHA-256 hash-chained audit logs (`GET /security/audit/verify`).
- **Governance, architecture & audit evidence:** `architecture/`, `governance/`, `runtime/`, `security-tests/`, and executed workflow evidence under `evidence/` (`architecture-inventory.md`, `risk-classification.md`, `threat-model.md`, `control-design.md`, `verification.md`, `security-evidence.md`).

## Repository layout

See the specification layout: `src/ledgerguard/` (domain, ports, adapters, core, api, migrations),
`src/enterprise_ai_security/`, `skills/`, `policies/`, `governance/`, `architecture/`, `runtime/`,
`evidence/`, `security-tests/`, `scripts/`, `evals/`, `tests/`, `fixtures/`, `prompts/`, `ops/`,
`ui/`, `infra/terraform/{aws,azure,gcp}`, and `docs/` (ADRs, runbooks, design concerns).

## Configuration

All configuration comes from environment variables; see `.env.example`. Notable flags:

- `EXECUTION_MODE=shadow|active`: shadow mode records proposed entries without ledger writes.
- `FEATURE_AUTO_POST_ENABLED=false`: master kill switch forcing human review.
- `SECURITY_KILL_SWITCH=true`: immediate control-plane emergency stop blocking all runs, tools, and approvals.
- `REQUIRE_APPROVER_TOKEN=true`: enforces distinct same-tenant EdDSA `X-Approver-Token` (`approvals:grant`) on `/runs/{run_id}/resume`.
- `CANARY_VENDOR_ALLOWLIST`: limits autonomous posting to listed vendors.
- `MAX_TOOL_CALLS=12` and `MAX_RUN_COST_USD_MICROS=250000`: budget kill switch (`BUDGET_EXCEEDED`).
