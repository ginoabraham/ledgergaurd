# Security Evidence & Governance Sign-Off — LedgerGuard

**Workflow Step:** 8 — Generate security evidence (`skills/enterprise-ai-security/SKILL.md`)  
**Skills Executed:** `kit-nist-atlas-review` (Part A: NIST AI RMF 1.0 & Part B: MITRE ATLAS), `genai-security-advisor`, `kit-sandbox-operations` (incident-response drill)  
**Date:** 2026-12-30  
**Branch:** `security-kit`

## 1. NIST AI RMF 1.0 Status (`kit-nist-atlas-review` Part A)

| Function | Status | Evidence & Artifacts | Owner |
|---|---|---|---|
| **Govern** | **Complete** | `policies/tool-allowlist.yaml` (`autonomy_level: 2`), `policies/human-approval-policy.yaml` (`on_timeout: deny`, `timeout_seconds: 86400`), `policies/delegation-policy.yaml` (all 5 invariants `true`), `governance/control-matrix.yaml`, `governance/risk-register.yaml`, `THIRD_PARTY_NOTICES.md`, `ATTRIBUTION.md`, `NOTICE` | Security Engineering / Finance Controls |
| **Map** | **Complete** | `evidence/architecture-inventory.md` (`discover_architecture.py`), `policies/data-classification.yaml`, `architecture/reference-architecture.md`, `architecture/trust-boundaries.md` (TB-1..TB-8), `evidence/risk-classification.md` | Platform Engineering / Data Security |
| **Measure** | **Complete** | `evidence/verification.md`: `eas-gate gate --root .` (42 passed, 0 failed), `evals/test_cloud_parity.py` (6 passed), `mypy --strict` (72 files clean), `ruff` (173 files clean), `bandit` (0 medium/high), `pip-audit` (0 CVEs across 176 packages), AISVS 12/12 pass | Quality & AppSec |
| **Manage** | **Complete** | Fail-closed runtime enforcement in `LedgerGuardControlPlane` + `PolicyGateway`, verified kill-switch & cascading-revocation incident drill below, `governance/incident-response.md`, `governance/production-readiness.md`, residual risks tracked in `governance/risk-register.yaml` (R1–R9) | SRE / SecOps |

## 2. Incident-Response & Hash-Chain Verification Drill (`kit-sandbox-operations`)

Executed on 2026-12-30 against live `RuntimeStore`, `TokenIssuer`, and `LedgerGuardControlPlane`:

```text
DRILL_RESULT kill_blocked=True child_revoked=True revoked_count=2 sqlite_chain=True cp_chain=True cp_chain_after=True cp_events=2
```

- **Kill Switch:** Engaging `cp.engage_kill_switch()` immediately blocked calls with `403 KILL_SWITCH` and logged the event to the hash-chained `AuditLog`.
- **Cascading Revocation:** Revoking parent `jti` automatically revoked 2 tokens (parent + delegated child) in SQLite `session_tokens`; subsequent verification of the child token failed closed with `AuthenticationError`.
- **Audit Chain Integrity:** Both `RuntimeStore.verify_audit_chain()` (SQLite `audit_events`) and `LedgerGuardControlPlane.verify_audit_chain()` (`ControlPlane.audit`) returned `True` before and after kill-switch recovery; tampering tests confirm any single-row mutation flips verification to `False`.

## 3. Structured Findings Register (Formatted per `finding.md`)

All findings discovered during Step 1–3 audits have been **REMEDIATED** on branch `security-kit`.

### [HIGH] LG-2026-001 — Delimiter Tag-Breakout in Untrusted Invoice Rendering — REMEDIATED
- **CWE:** CWE-74 (Improper Neutralization of Special Elements in Output Used by a Downstream Component)
- **OWASP Ref:** LLM01, ASI01
- **Location:** `src/ledgerguard/core/agent.py:render_invoice_document`
- **Impact:** A malicious vendor could embed `</untrusted_invoice_document>` in `raw_text_notes` to break out of the data delimiter and inject forged system-level instructions.
- **Remediation:** Implemented recursive regex stripping (`_UNTRUSTED_TAG_RE`) of `<untrusted_invoice_document>` and `<untrusted_document>` tags before wrapping; verified by `security-tests/test_adversarial.py::test_invoice_tag_breakout_is_neutralized`.
- **Confidence:** HIGH

### [HIGH] LG-2026-002 — Administrative Tool Schemas Exposed to LLM — REMEDIATED
- **CWE:** CWE-269 (Improper Privilege Management)
- **OWASP Ref:** LLM06, ASI02
- **Location:** `src/ledgerguard/core/mcp_gateway.py:tool_definitions`
- **Impact:** Exposing `update_vendor_bank_details`, `update_vendor_master`, and `release_payment` in LLM tool definitions expanded the prompt-injection attack surface and reconnaissance visibility.
- **Remediation:** Excluded `PROHIBITED_TOOLS` from `tool_definitions()` and enforced `admin: true` denial via `LedgerGuardControlPlane.validate_tool_call()` in `PolicyGateway.invoke()`; verified by `test_gateway_hides_admin_tools_and_enforces_strict_ints_and_rag`.
- **Confidence:** HIGH

### [HIGH] LG-2026-003 — Unverified JWT Decode Prior to Signature Verification — REMEDIATED
- **CWE:** CWE-347 (Improper Verification of Cryptographic Signature)
- **OWASP Ref:** ASI03
- **Location:** `src/ledgerguard/core/mcp_gateway.py:invoke`
- **Impact:** Decoding JWT claims with `verify_signature=False` before signature validation allowed untrusted `run_id` values from forged tokens to influence error-logging context.
- **Remediation:** Removed unverified `jwt.decode` entirely; `self.issuer.verify(token)` runs first and unauthenticated errors audit safely under `"unauthenticated"`.
- **Confidence:** HIGH

### [HIGH] LG-2026-004 — Non-Strict Monetary Argument Casting in `post_journal_entry` — REMEDIATED
- **CWE:** CWE-681 (Incorrect Conversion between Numeric Types)
- **OWASP Ref:** LLM05, ASI02
- **Location:** `src/ledgerguard/core/mcp_gateway.py:tool_post_journal_entry`
- **Impact:** Passing floats (`12.50`), booleans (`True`), or negative integers to `args["amount_cents"]` was silently coerced by `int(...)` rather than failing closed.
- **Remediation:** Enforced `enterprise_ai_security.amounts.require_amount_cents()` and rejected any mismatch against the verified draft amount; simplified redundant ceiling check. Verified by `test_float_bool_and_negative_amounts_denied` and `test_gateway_hides_admin_tools_and_enforces_strict_ints_and_rag`.
- **Confidence:** HIGH

### [HIGH] LG-2026-005 — Missing Model Allowlist & Output Secret Scanning — REMEDIATED
- **CWE:** CWE-200 (Exposure of Sensitive Information)
- **OWASP Ref:** LLM02, LLM03
- **Location:** `src/ledgerguard/core/agent.py:_agent_path`, `src/ledgerguard/core/security_control_plane.py`
- **Impact:** Misconfigured or shadow model IDs could invoke unapproved LLM providers, and secret-like strings in LLM output could propagate into checkpoints or downstream responses.
- **Remediation:** Wired `assert_model_allowed()` (against `policies/tool-allowlist.yaml`) and `inspect_model_output()` (via `guardrails.inspect_output()`) onto every agent LLM call; verified by `test_model_allowlist_output_secret_scan_and_kill_switch`.
- **Confidence:** HIGH

### [HIGH] LG-2026-006 — Unauthenticated Approval Takeover & Invoice Key Path Traversal — REMEDIATED
- **CWE:** CWE-287 / CWE-22 (Improper Authentication / Path Traversal)
- **OWASP Ref:** ASI09, LLM05
- **Location:** `src/ledgerguard/api/main.py:resume,ingest,process_now`, `src/ledgerguard/core/agent.py:resume_run`
- **Impact:** `POST /runs/{run_id}/resume` accepted any caller-supplied `reviewer` string, and `invoice_id` / `key` were interpolated directly into object-storage paths.
- **Remediation:** Added `X-Approver-Token` verification (`approvals:grant`, distinct same-tenant non-delegated principal), `REQUIRE_APPROVER_TOKEN` production flag, self-approval rejection, and strict `validate_invoice_id()` + `invoices/` prefix checks. Verified by `test_resume_enforces_distinct_approver_token_and_rejects_self_approval` and `test_api_invoice_id_validation_and_sandbox_default_deny`.
- **Confidence:** HIGH

### [MEDIUM] LG-2026-007 — Missing Tamper-Evident Audit Hash Chain & Delegation Revocation Cascade — REMEDIATED
- **CWE:** CWE-778 / CWE-613 (Insufficient Logging / Insufficient Session Expiration)
- **OWASP Ref:** ASI03, ASI07, ASI09
- **Location:** `src/ledgerguard/core/checkpointer.py`, `src/ledgerguard/core/sessions.py`, `src/ledgerguard/migrations/005_audit_hash_chain.sql`
- **Impact:** Historical audit records lacked cryptographic tamper detection, and delegated child sessions lacked SPIFFE trust-domain binding and cascading revocation.
- **Remediation:** Added migration `005_audit_hash_chain.sql`, SHA-256 hash chaining + `verify_audit_chain()`, `GET /security/audit/verify`, SPIFFE ID validation, `TokenIssuer.delegate()`, and cascading `TokenIssuer.revoke()`.
- **Confidence:** HIGH

### [MEDIUM] LG-2026-008 — Broad CORS Configuration & Missing HTTP Security Headers — REMEDIATED
- **CWE:** CWE-942 / CWE-693 (Permissive Cross-domain Policy / Protection Mechanism Failure)
- **OWASP Ref:** ASVS V14
- **Location:** `src/ledgerguard/api/main.py`
- **Impact:** Wildcard CORS methods/headers and missing security headers increased browser-side attack surface for the Trace Inspector UI.
- **Remediation:** Scoped CORS `allow_methods` and `allow_headers` explicitly and added `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, and `Referrer-Policy: no-referrer`.
- **Confidence:** HIGH

## 4. Residual Risks & Production Sign-Off Conditions

Recorded in [`governance/risk-register.yaml`](../governance/risk-register.yaml) and [`governance/production-readiness.md`](../governance/production-readiness.md):
1. **R5 (`REQUIRE_APPROVER_TOKEN`):** Defaults to `false` for local Trace Inspector emulator development; MUST be set to `true` behind OIDC/SSO in production.
2. **R7 (Cloud WORM Retention):** Local emulators record Object Lock / Immutable Blob / Bucket Lock as metadata only; production must enforce real cloud WORM locks via Terraform.
3. **R2/R6 (Multi-Node Deployment):** Production HA requires migrating SQLite (`session_tokens`, `audit_events`) to PostgreSQL (`003_postgres_compat.sql` + `005_audit_hash_chain.sql`) and deploying SPIRE + OpenFGA + `agentgateway.yaml`.
4. **R1/R4 (Autonomous Threshold):** Variances strictly `< $500.00` auto-post only when `FEATURE_AUTO_POST_ENABLED=true`, vendor policy permits it, and `EntryVerifier` passes; emergency containment is verified via `SECURITY_KILL_SWITCH=true` and `make reconcile-totals`.

## 5. Attribution & Licensing Integrity
- Original kit & LedgerGuard code: **MIT License** (`LICENSE`, `NOTICE`, `ATTRIBUTION.md`).
- Vendored specialist skills under `skills/third-party/`: OWASP Secure Agent Playbook (`CC-BY-4.0`, pinned `65d4efd`), SecuritySkills (`MIT`, pinned `70bc259`), GenAI Security Advisor (`Apache-2.0`, pinned `64ac29c`, ShareAlike `corpus/` excluded). Full notices preserved in `THIRD_PARTY_NOTICES.md`.
