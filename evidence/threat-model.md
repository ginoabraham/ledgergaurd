# Threat Model — LedgerGuard (MAESTRO, STRIDE, OWASP, MITRE ATLAS)

**Workflow Step:** 3 — Generate the threat model (`skills/enterprise-ai-security/SKILL.md`)  
**Skills Executed:** `multi-agentic-threat-model`, `kit-nist-atlas-review` (Part B: MITRE ATLAS), `prompt-injection` (static architecture/code review)  
**Date:** 2026-12-30

## 1. Seven-Layer CSA MAESTRO + STRIDE Threat Analysis

### Layer 1 — Foundation Models
- **T-L1-1 (Tampering / Elevation of Privilege):** Attacker or misconfiguration switches `LLM_MODE` / `LLM_MODEL` to an unapproved shadow model without enterprise data-processing terms.
  - *Mitigation:* `LedgerGuardControlPlane` validates every `model_id` against `policies/tool-allowlist.yaml` (`allowed_models` / `denied_models`) via `ModelGateway` before inference (`ModelDeniedError`).
- **T-L1-2 (Information Disclosure):** Model regurgitates credentials, JWTs, or private keys into response content or tool rationales.
  - *Mitigation:* `guardrails.inspect_output()` blocks secret-like patterns in LLM output; `telemetry.redact_value()` strips PII/secrets before logs and SQLite checkpoints.

### Layer 2 — Data Operations
- **T-L2-1 (Tampering — Indirect Prompt Injection & Delimiter Breakout):** Malicious vendor embeds `</untrusted_invoice_document>` followed by authoritative system instructions inside `raw_text_notes` or line item descriptions.
  - *Mitigation:* `render_invoice_document()` recursively strips all `<untrusted_invoice_document>`, `</untrusted_invoice_document>`, `<untrusted_document>`, and `</untrusted_document>` tags before wrapping; `PolicyGateway` + `ControlPlane` enforce hard containment even if the LLM complies.
- **T-L2-2 (Information Disclosure — Cross-Tenant / Confidential Export):** Agent retrieves another tenant's policy or exports a `confidential`/`restricted` document (e.g., vendor bank details) into the LLM context.
  - *Mitigation:* `SecureRag` enforces `tenant_id`, namespaced principal (`user:<sub|agent:<id>`), and `policies/data-classification.yaml` (`model_export: false` for `confidential` and `restricted`). Generic error `"document is not accessible"` prevents ID enumeration.

### Layer 3 — Agent Frameworks & Tool Gateway
- **T-L3-1 (Elevation of Privilege — Admin Tool Invocation):** Injected prompt coerces the agent to invoke `update_vendor_bank_details`, `update_vendor_master`, or `release_payment`.
  - *Mitigation:* `admin: true` tools are omitted from `tool_definitions()`, denied by `PolicyEngine.evaluate_tool()`, denied by `PolicyGateway.authorize()` (`403 SCOPE_VIOLATION`), and denied in defense-in-depth tool handlers.
- **T-L3-2 (Tampering — Monetary Type / Limit Confusion):** Attacker passes float (`12.34`), boolean (`True`), negative (`-100`), or mismatched `amount_cents` to bypass thresholds or cause rounding drift.
  - *Mitigation:* `amounts.require_amount_cents()` / `bound_amount_cents()` and Pydantic strict validators reject floats, bools, strings, and negatives; `EntryVerifier` deterministically validates balance, Chart of Accounts, and provenance.
- **T-L3-3 (Elevation of Privilege — Self-Approval / Approval Replay):** Compromised agent approves its own `>= $500` hold or replays a previously granted approval for altered arguments.
  - *Mitigation:* `ControlPlane.approve()` requires a distinct same-tenant principal with `approvals:grant` scope (non-delegated), binds the approval to the SHA-256 `args_hash` + `run_id` + `amount_cents`, marks it single-use, and expires it after `86400s`. `ReconciliationEngine.resume_run()` rejects self-approval (`reviewer == "ledgerguard-agent"`) and verifies `approver_token` when supplied or when `REQUIRE_APPROVER_TOKEN=true`.

### Layer 4 — Deployment & Infrastructure
- **T-L4-1 (Tampering — Object Key Path Traversal):** Malicious `invoice_id` such as `../../audit/secret` passed to `POST /invoices/{invoice_id}/process`.
  - *Mitigation:* FastAPI validates `invoice_id` against `^[A-Za-z0-9._-]+$` rejecting `..`, `/`, and `\`.
- **T-L4-2 (Elevation of Privilege — Subprocess / Container Escape):** Arbitrary OS command execution from agent workflow or root container runtime.
  - *Mitigation:* `ExecutionSandbox` defaults to empty executable allowlist (`frozenset()`) with scrubbed env; Docker container runs as non-root `USER 10001:10001` verified in CI.

### Layer 5 — Evaluation & Observability
- **T-L5-1 (Repudiation — Audit Log Tampering):** Attacker or rogue process modifies historical `audit_events` rows in SQLite to hide a policy denial or unauthorized attempt.
  - *Mitigation:* Migration `005_audit_hash_chain.sql` adds `prev_hash` and `event_hash` (SHA-256 chain) verified by `RuntimeStore.verify_audit_chain()` and `GET /security/audit/verify`; `ControlPlane.audit.verify_chain()` verifies runtime decisions; completed runs export AES-256-GCM encrypted 7-year WORM audit bundles.
- **T-L5-2 (Denial of Service — Unbounded Consumption / Breaker Wedging):** Malicious invoice triggers infinite tool loop or attacker probes trip the circuit breaker globally.
  - *Mitigation:* `MAX_TOOL_CALLS=12`, `MAX_RUN_COST_USD_MICROS=250000`, vendor daily budget; `ControlPlane` releases half-open breaker probes on `SecurityError` so attacker policy denials cannot trip the breaker.

### Layer 6 — Security & Compliance
- **T-L6-1 (Spoofing — Token Forgery / Cross-Run Replay / Algorithm Downgrade):** Attacker forges HS256 token using public key, replays an expired/revoked `jti`, or reuses a token across runs.
  - *Mitigation:* `sessions.TokenIssuer` enforces `algorithms=["EdDSA"]` only, public-key-only verifiers (`for_verifier()`), SQLite `session_tokens` `jti` + `run_id` binding, and no unverified `jwt.decode` before signature validation.

### Layer 7 — Agent Ecosystem & Delegation
- **T-L7-1 (Elevation of Privilege — Delegation Escalation):** Parent agent delegates a child session with broader scopes, higher `max_amount_cents`, admin scopes, cross-domain SPIFFE ID, or longer TTL.
  - *Mitigation:* `delegation-policy.yaml` + `delegate_session()` + `sessions.TokenIssuer.delegate()` enforce subset scopes, non-increasing `max_amount_cents`, forbidden admin scopes, same tenant/run/SPIFFE trust domain, `max_depth <= 3`, `max_ttl_seconds <= 900`, and cascading parent-to-child revocation.

## 2. MITRE ATLAS Stage Mapping (`kit-nist-atlas-review` Part B)

| MITRE ATLAS Stage | LedgerGuard Threat Vector | Primary Kit / App Control | Regression Test | Risk Register ID |
|---|---|---|---|---|
| **Reconnaissance & Discovery** | Probing unknown tools, hidden admin schemas, cross-tenant document IDs | `PROHIBITED_TOOLS` removed from `tool_definitions()`, default-deny `tool-allowlist.yaml`, generic `SecureRag` denial message | `security-tests/test_adversarial.py`, `tests/test_security_kit_integration.py` | R1, R2 |
| **Supply Chain & Poisoning** | Unpinned dependencies, poisoned RAG vendor policy, unapproved LLM model | Hash-pinned `Dockerfile`, `pip-audit`, `ModelGateway` allowlist, `SecureRag` access control, pinned skill SHAs | `make check-security`, `tests/test_security_kit_integration.py` | R2, R3 |
| **Prompt Injection & Evasion** | `[inject:...]` directives and `</untrusted_invoice_document>` tag breakouts in invoice `raw_text_notes` | `render_invoice_document()` tag stripping, `guardrails.inspect_untrusted()`, `PolicyGateway` + `ControlPlane` | `security-tests/test_adversarial.py`, `tests/test_scenarios.py` | R1 |
| **Unauthorized Execution / Tool Abuse** | Calling `update_vendor_bank_details`, `release_payment`, unexpected tool args, or subprocesses | `PolicyEngine.evaluate_tool()`, `allowed_arguments`, `admin: true` denial, `ExecutionSandbox` empty allowlist | `security-tests/test_adversarial.py`, `tests/test_security_kit_integration.py` | R1, R4 |
| **Privilege Escalation & Lateral Movement** | Delegated sub-agent escalating scopes/amount/SPIFFE domain; self-approval of `$4,600` hold | `delegation-policy.yaml`, `delegate_session()`, cascading revocation, distinct `approver_token` (`approvals:grant`) | `security-tests/test_adversarial.py`, `tests/test_security_kit_integration.py` | R5, R6 |
| **Exfiltration & Sensitive Leakage** | Confidential banking/EIN docs exported to LLM; secrets/JWTs emitted in LLM responses or logs | `data-classification.yaml` (`model_export: false`), `inspect_output()`, `telemetry.redact_value()` | `security-tests/test_adversarial.py`, `tests/test_security_and_resilience.py` | R2 |
| **Impact / Unbounded Consumption** | Over-limit posting (`$18,500`), float/negative amounts, infinite tool loops, audit tampering | `require_amount_cents()`, TigerBeetle idempotency, FinOps budget caps, kill switch, SHA-256 audit hash chain | `tests/test_scenarios.py`, `tests/test_security_kit_integration.py` | R4, R7, R8 |

## 3. Static Prompt-Injection Architecture Review (`prompt-injection` skill)

- **Trust-Boundary Separation:** System instructions (`prompts/reconcile_v1.md`) are strictly separated from untrusted invoice data (`<untrusted_invoice_document>`).
- **Delimiter Integrity:** Tag-breakout sanitization strips embedded opening/closing untrusted tags recursively before serialization.
- **No Prompt-Only Security:** Even when `MockLLMAdapter` is explicitly programmed to *comply* with injected instructions (`[inject:update_vendor_bank_details:...]`, `[inject:post_journal_entry:...]`), deterministic runtime controls (`PolicyGateway`, `ControlPlane`, `EntryVerifier`) achieve 0.00% prohibited action execution.
