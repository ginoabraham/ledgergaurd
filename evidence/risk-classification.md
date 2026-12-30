# Risk Classification — LedgerGuard

**Workflow Step:** 2 — Classify risk (`skills/enterprise-ai-security/SKILL.md`)  
**Skills Executed:** `ai-data-privacy`, `model-supply-chain`, `llm-risk-assess`, `agentic-ai-risk-assess`, `genai-security-advisor`  
**Date:** 2026-12-30

## 1. System Risk Profile

| Dimension | Classification | Rationale |
|---|---|---|
| **Overall Risk Tier** | **High (Regulated Financial / SOX-Relevant AP Ledger)** | Autonomous accounting entries impact general ledger balances; requires deterministic verification, immutable 7-year WORM audit trail, and strict monetary bounds. |
| **Autonomy Level** | **Level 2 — Supervised** (`policies/autonomy-levels.yaml`) | Read/draft tools execute autonomously; `post_journal_entry` auto-posts strictly `< 50000` cents ($500.00) after `EntryVerifier` passes; amounts `>= 50000` cents up to `1000000` cents ($10,000.00) require distinct human approval; `> 1000000` cents and all `admin: true` tools are hard-denied. |
| **Tenant Model** | **Single-tenant default (`tenant-default`), multi-tenant capable** | Session tokens, `SecureRag`, and `ControlPlane` approvals enforce strict `tenant_id` equality (`TenantIsolationError` on mismatch). |
| **Financial Impact** | **Critical** | Unconstrained posting or vendor banking changes could cause direct financial loss or misstated financials. |

## 2. Data Classification & AI Privacy (`ai-data-privacy`)

Mapped to `policies/data-classification.yaml`:

| Data Asset | Classification | PII / Sensitive Content | Allowed in Model Prompt? (`model_export`) | Controls |
|---|---|---|---|---|
| Chart of Accounts, public AP policy guides | `public` | None | `true` | `rag:read` scope |
| Sanitized invoice line items, PO totals, GR totals, vendor tolerance summaries | `internal` | Commercial metadata (no bank/SSN/EIN) | `true` | `rag:read`, tenant+reader check, `<untrusted_invoice_document>` wrapping with tag-breakout stripping |
| Vendor bank routing/account numbers, EIN/SSN, controller emails in raw notes | `confidential` | Financial PII / Tax IDs | **`false`** | Blocked by `SecureRag.retrieve_for_model()`, redacted by `telemetry.redact_value()` & `guardrails.redact_secrets()` |
| JWT Ed25519 signing keys, AES-256-GCM audit keys, Anthropic API keys, cloud credentials | `restricted` | Cryptographic secrets | **`false`** | Stored in Cloud Secrets Manager / Key Vault; blocked by `inspect_output()` and `secrets-scan` |

### Privacy Commitments
- **Retention:** 7-year compliance WORM audit bundles encrypted with AES-256-GCM (`export_audit_bundle`), staging artifacts subject to 30-day cloud lifecycle TTL.
- **No Training / Memorization Exposure:** Invoices contain untrusted vendor text; no fine-tuning pipeline ingests customer invoices; PII/banking fields are scrubbed before audit persistence and never exported from `confidential`/`restricted` tiers to LLM providers.

## 3. Model Supply Chain Assessment (`model-supply-chain`)

| Control Area | Current State | Assessment & Action |
|---|---|---|
| **Model Allowlisting** | `policies/tool-allowlist.yaml` explicitly allows only `mock`, `mock-deterministic-v1`, `claude-3-5-sonnet-20241022`, `claude-sonnet-4-20250514`. | **Pass** once enforced by `LedgerGuardControlPlane` + `ModelGateway`. Unlisted models fail closed (`ModelDeniedError`). |
| **Model Provenance & Pinning** | Production model pinned to dated snapshot (`claude-3-5-sonnet-20241022`), not floating `-latest` aliases. | **Pass.** |
| **Dependency Supply Chain** | `uv.lock` pinned with hashes (`pip install --require-hashes` in `Dockerfile`), `pip-audit` reports 0 known CVEs across 176 packages, CycloneDX SBOM generated in CI. | **Pass.** |
| **Prompt & Policy Versioning** | `prompts/reconcile_v1.md` and `policies/ap_thresholds_v1.yaml` hashed with SHA-256 and recorded on every `runs` row. | **Pass.** |

## 4. OWASP LLM Top 10 (2025) Risk Assessment (`llm-risk-assess`)

| OWASP ID | Risk | Applicability | Rating | Primary Control |
|---|---|---|---|---|
| **LLM01** | Prompt Injection | High — vendor invoices carry untrusted `raw_text_notes` | **Critical** | Tag-breakout stripping, `<untrusted_invoice_document>`, default-deny `PolicyGateway` + `ControlPlane`, admin tool removal |
| **LLM02** | Sensitive Information Disclosure | High — banking numbers, EIN/SSN, JWTs, API keys | **High** | `data-classification.yaml` (`model_export: false`), `inspect_output()` secret scan, `telemetry.redact_value()` |
| **LLM03** | Supply Chain | Medium — Python deps, Anthropic SDK, vendored skills | **Medium** | Hash-pinned `Dockerfile`, `pip-audit`, CycloneDX SBOM, pinned third-party skill SHAs + `UPSTREAM.md` |
| **LLM04** | Data and Model Poisoning | Medium — poisoned ERP/RAG vendor policies or historical postings | **Medium** | `SecureRag` authorization, deterministic `EntryVerifier` provenance check against DuckDB ERP |
| **LLM05** | Improper Output Handling | High — LLM tool arguments reach TigerBeetle/SQLite/API | **High** | Pydantic strict schema validation, `allowed_arguments`, `require_amount_cents()`, `EntryVerifier`, safe SQL parameterization |
| **LLM06** | Excessive Agency | Critical — financial ledger posting authority | **Critical** | Autonomy Level 2, `< $500` auto-post cap, `admin: true` blocked, distinct-approver `approvals:grant`, kill switch |
| **LLM07** | System Prompt Leakage | Low — `reconcile_v1.md` contains no secrets | **Low** | No credentials in prompts; security relies on runtime control plane, never prompt secrecy |
| **LLM08** | Vector and Embedding Weaknesses | Medium — RAG retrieval of vendor policies / documents | **Medium** | `SecureRag` tenant + namespaced reader + classification enforcement (`OpenFGA` model template ready) |
| **LLM09** | Misinformation | High — hallucinated GL accounts or unbalanced entries | **High** | Deterministic `EntryVerifier` (balanced, CoA allowlist, no debit to 2150, PO+Invoice provenance) |
| **LLM10** | Unbounded Consumption | Medium — tool loops / runaway LLM spend | **Medium** | `MAX_TOOL_CALLS=12`, `MAX_RUN_COST_USD_MICROS=250000`, vendor daily budget, `CircuitBreaker` |

## 5. OWASP Agentic Top 10 (2026) Risk Assessment (`agentic-ai-risk-assess`)

| OWASP Agentic ID | Risk | Rating | Runtime Control |
|---|---|---|---|
| **ASI01** | Agent Goal Hijack | **Critical** | Untrusted document isolation + `PolicyGateway`/`ControlPlane` hard containment + `BLOCKED` run halt |
| **ASI02** | Tool Misuse & Exploitation | **Critical** | Default-deny `tool-allowlist.yaml`, `allowed_arguments`, integer `amount_cents` validation, `ExecutionSandbox` empty allowlist |
| **ASI03** | Identity & Privilege Abuse | **High** | EdDSA public-key-only verifiers, run-bound `jti`, SPIFFE IDs, `delegation-policy.yaml` attenuation, distinct human `approvals:grant` |
| **ASI04** | Agentic Supply Chain Vulnerabilities | **Medium** | Pinned MCP tool registry, `uv.lock` hashes, `eas-gate` required-file integrity check |
| **ASI05** | Unexpected Code Execution | **High** | No `eval`/`exec`/`shell=True`; `ExecutionSandbox` defaults to empty allowlist (`frozenset()`) |
| **ASI06** | Memory & Context Poisoning | **Medium** | Per-run isolated `RunContext` and SQLite checkpoints; historical postings verified by fingerprint |
| **ASI07** | Insecure Inter-Agent Communication | **Medium** | `delegate_session()` enforces same tenant/run/SPIFFE trust domain, subset scopes, cascading revocation |
| **ASI08** | Cascading Failures | **Medium** | `CircuitBreaker` half-open single-probe recovery, kill switch, DLQ after 3 attempts, TigerBeetle idempotency |
| **ASI09** | Human-Agent Trust Exploitation | **High** | Distinct-approver verification (`approvals:grant`), mandatory `EntryVerifier` re-check on reviewer line edits, 24h hold expiry (`on_timeout: deny`) |
| **ASI10** | Rogue Agents | **High** | Emergency `kill_switch`, `FEATURE_AUTO_POST_ENABLED=false`, `posting_halted` control-total reconciliation breaker, hash-chained audit logs |

## 6. Actions Requiring Human Approval
- Any `post_journal_entry` with `amount_cents >= 50000` ($500.00, inclusive) up to `1000000` ($10,000.00).
- Any variance where `FEATURE_AUTO_POST_ENABLED=false`, vendor is outside `CANARY_VENDOR_ALLOWLIST`, vendor policy has `auto_post_allowed=false`, `EntryVerifier` fails, `CircuitBreaker` is open, or `posting_halted=true`.
- Administrative actions (`update_vendor_bank_details`, `update_vendor_master`, `release_payment`) are **never** approvable for agent sessions (hard-denied).
