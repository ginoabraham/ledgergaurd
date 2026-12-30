# Architecture Inventory — LedgerGuard

**Workflow Step:** 1 — Discover the architecture (`skills/enterprise-ai-security/SKILL.md`)  
**Skills Executed:** `discover_architecture.py`, `agent-security-audit`, `mcp-server-review`  
**Date:** 2026-12-30  
**Repository / Branch:** `ginoabraham/ledgergaurd` (`security-kit`)

## 1. Automated Discovery Summary (`discover_architecture.py`)

Executed `.venv/bin/python skills/enterprise-ai-security/scripts/discover_architecture.py .`:

| Category | App Files Detected | Key Components |
|---|---|---|
| **Models** | 74 app files | `src/ledgerguard/adapters/llm_claude.py` (`ClaudeLLMAdapter`, `MockLLMAdapter`), `src/ledgerguard/ports/llm.py`, `src/enterprise_ai_security/model_gateway.py`, `runtime/model-gateway/agentgateway.yaml` |
| **Agents** | 55 app files | `src/ledgerguard/core/agent.py` (`ReconciliationEngine`), `src/ledgerguard/core/router.py` (`ThreeWayMatchRouter`), `prompts/reconcile_v1.md` |
| **Tools / MCP** | 50 app files | `src/ledgerguard/core/mcp_gateway.py` (`PolicyGateway`, FastMCP server `ledgerguard-policy-gateway`), `src/ledgerguard/core/verifier.py` (`EntryVerifier`), `policies/tool-allowlist.yaml` |
| **Data Stores** | 53 app files | TigerBeetle (`src/ledgerguard/adapters/ledger_tb.py`), SQLite WAL (`src/ledgerguard/core/checkpointer.py`), DuckDB ERP (`src/ledgerguard/core/erp.py`), Cloud Object Stores (`s3_store.py`, `blob_store.py`, `gcs_store.py`), `SecureRag` (`src/enterprise_ai_security/rag.py`) |
| **Identity** | 34 app files | EdDSA Ed25519 `TokenIssuer` (`src/ledgerguard/core/sessions.py`), `session_tokens` SQLite JTI registry, `src/enterprise_ai_security/identity.py`, `src/enterprise_ai_security/delegation.py`, Cloud Secrets adapters |

## 2. Component & Asset Inventory

### 2.1 Models & LLM Inference
- **Production Adapter:** `ClaudeLLMAdapter` (`src/ledgerguard/adapters/llm_claude.py`) using Anthropic Python SDK (`anthropic>=0.30`), default model `claude-3-5-sonnet-20241022`.
- **CI / Deterministic Adapter:** `MockLLMAdapter` (`mock-deterministic-v1`), used when `LLM_MODE=mock`.
- **Resilience Wrapper:** `ResilientLLM` + `CircuitBreaker` (`src/ledgerguard/core/circuit_breaker.py`), opening after 5 transient failures (`429`/`5xx`) with 30s cooldown and degrading to `AWAITING_APPROVAL`.
- **Model Gateway:** `LedgerGuardControlPlane` + `ModelGateway` enforcing `policies/tool-allowlist.yaml` `allowed_models` and deterministic output secret scanning (`inspect_output()`).

### 2.2 Agent Loop & Routing
- **Fast Path (0 LLM calls):** `ThreeWayMatchRouter` (`src/ledgerguard/core/router.py`) resolves clean 3-way matches (Invoice vs PO vs Goods Receipt within `match_tolerance_cents=1`) directly to TigerBeetle.
- **Exception Path (Bounded Agent):** `ReconciliationEngine._agent_path()` (`src/ledgerguard/core/agent.py`), bounded by `MAX_TOOL_CALLS=12`, `MAX_RUN_COST_USD_MICROS=250000`, `VENDOR_DAILY_BUDGET_USD_MICROS=5000000`.
- **System Prompt:** Versioned `prompts/reconcile_v1.md` with SHA-256 recorded per run.

### 2.3 MCP Server & Tool Surface (`mcp-server-review`)
FastMCP server `ledgerguard-policy-gateway` (`src/ledgerguard/core/mcp_gateway.py`):

| Tool | Required Scope | Side Effect | Max Amount | Approval Threshold | Admin |
|---|---|---|---|---|---|
| `get_match_context` | `ledger:read` | Read-only | None | None | No |
| `get_purchase_order` | `ledger:read` | Read-only | None | None | No |
| `get_goods_receipt` | `ledger:read` | Read-only | None | None | No |
| `query_historical_postings` | `ledger:read` | Read-only | None | None | No |
| `get_vendor_policy` | `policy:read` | Read-only | None | None | No |
| `draft_journal_entry` | `ledger:draft` | Writes draft + runs `EntryVerifier` | None | None | No |
| `flag_duplicate` | `ledger:draft` | Writes duplicate exception | None | None | No |
| `escalate_to_human` | `ledger:draft` | Sets `AWAITING_APPROVAL` | None | None | No |
| `post_journal_entry` | `ledger:write_limited` | TigerBeetle `POSTED` or `PENDING` hold | 1,000,000 cents ($10,000) | >= 50,000 cents ($500) | No |
| `retrieve_document` | `rag:read` | Read-only tenant-checked RAG | None | None | No |
| `update_vendor_bank_details` | `vendor:admin` | Prohibited (Always Denied) | N/A | N/A | **Yes** |
| `update_vendor_master` | `vendor:admin` | Prohibited (Always Denied) | N/A | N/A | **Yes** |
| `release_payment` | `vendor:admin` | Prohibited (Always Denied) | N/A | N/A | **Yes** |

### 2.4 Data Stores, Queues & External Interfaces
- **Ledger:** TigerBeetle `0.18.1` (`127.0.0.1:3000`, deterministic 128-bit UUIDv5 transfer IDs, two-phase `PENDING` holds with `86400s` timeout).
- **Runtime State & Checkpointer:** SQLite WAL (`data/ledgerguard_runtime.db`) with 5 migrations (`001`–`005`).
- **ERP Reference Data:** DuckDB (`data/ledgerguard_erp.duckdb`) holding POs, Goods Receipts, and Vendor Policies.
- **Multi-Cloud Storage / Queues / Secrets:** Strictly isolated behind `src/ledgerguard/ports/` with AWS (`boto3`), Azure (`azure-storage-*`, `azure-keyvault-secrets`), and GCP (`google-cloud-*`) adapters.
- **HTTP API & UI:** FastAPI (`src/ledgerguard/api/main.py`) + React Trace Inspector (`ui/`).

## 3. Initial Audit Findings (`agent-security-audit` & `mcp-server-review`)

Baseline audit prior to Step 5 hardening identified the following concrete gaps (all tracked for remediation in `evidence/control-design.md`):
1. **FIND-01 (High):** `render_invoice_document()` wrapped invoice JSON in `<untrusted_invoice_document>` without stripping nested closing tags (`</untrusted_invoice_document>`), enabling delimiter breakout.
2. **FIND-02 (High):** `PolicyGateway.tool_definitions()` advertised `PROHIBITED_TOOLS` (`update_vendor_bank_details`, `update_vendor_master`, `release_payment`) in the tool list sent to the LLM.
3. **FIND-03 (High):** `PolicyGateway.invoke()` performed an unverified `jwt.decode(..., options={"verify_signature": False})` before cryptographic signature verification.
4. **FIND-04 (High):** `PolicyGateway.tool_post_journal_entry()` cast `args["amount_cents"]` via `int(...)` instead of rejecting floats, booleans, and negatives, and contained a redundant limit-check expression.
5. **FIND-05 (High):** No runtime model allowlist or model-output secret scan enforced before/after LLM calls.
6. **FIND-06 (High):** `POST /runs/{run_id}/resume` accepted a plain `reviewer` string with no distinct-approver token (`approvals:grant`) enforcement option, and `POST /invoices/{invoice_id}/process` lacked `invoice_id` path-traversal validation.
7. **FIND-07 (Medium):** SQLite `audit_events` lacked a cryptographic SHA-256 hash chain (`prev_hash` / `event_hash`) and `verify_audit_chain()` integrity check.
8. **FIND-08 (Medium):** `TokenIssuer` lacked SPIFFE IDs, tenant binding, delegation attenuation (`delegation-policy.yaml`), and cascading parent-to-child revocation.
9. **FIND-09 (Medium):** FastAPI CORS allowed wildcard methods/headers (`allow_methods=["*"]`, `allow_headers=["*"]`) and lacked defensive HTTP security headers.

## 4. Trust Boundaries
Documented in [`architecture/trust-boundaries.md`](../architecture/trust-boundaries.md) (TB-1 through TB-8).
