# Security Control Design — LedgerGuard

**Workflow Step:** 4 — Design security controls (`skills/enterprise-ai-security/SKILL.md`)  
**Skills Executed:** `kit-runtime-integration`, `prompt-injection`, `agentic-ai-risk-assess`, `genai-security-advisor`  
**Date:** 2026-12-30

## 1. Design Principles
1. **Independent Runtime Enforcement:** Advisory skills (`skills/`) guide engineering; every runtime decision is enforced by `LedgerGuardControlPlane` (`src/ledgerguard/core/security_control_plane.py`) + FastMCP `PolicyGateway` + `EntryVerifier`.
2. **Fail Closed:** Missing tokens, invalid signatures, unknown tools, unlisted models, unknown arguments, floats/bools/negatives, unknown data classifications, expired approvals, and engaged kill switches all deny by default.
3. **Zero Breaking Regression to Hexagonal Architecture:** All kit integration lives in `src/ledgerguard/core/` and `src/enterprise_ai_security/`, keeping `src/ledgerguard/adapters/{aws,azure,gcp}/` strictly isolated behind `src/ledgerguard/ports/`.

## 2. Finding-to-Control Remediation Plan

| Finding ID | Baseline Gap | Target Control ID | Design / Implementation |
|---|---|---|---|
| **FIND-01** | Delimiter breakout in `render_invoice_document()` | `C-DATA-2` | Recursively strip `<untrusted_invoice_document>`, `</untrusted_invoice_document>`, `<untrusted_document>`, `</untrusted_document>` tags from serialized invoice JSON before wrapping. |
| **FIND-02** | `PROHIBITED_TOOLS` advertised in `tool_definitions()` | `C-AZ-1` | Exclude `PROHIBITED_TOOLS` (`admin: true`) from `PolicyGateway.tool_definitions()` so live LLMs are never presented admin tool schemas, while keeping server-side deny handlers for defense in depth. |
| **FIND-03** | Unverified `jwt.decode(..., verify_signature=False)` in `PolicyGateway.invoke()` | `C-ID-1` | Remove unverified JWT decoding; call `self.authorize(token, tool_name)` first and log unauthenticated denials safely without trusting unverified claims. |
| **FIND-04** | Loose `int()` cast on `amount_cents` & redundant limit check in `tool_post_journal_entry()` | `C-AMT-1` | Validate `amount_cents` via `enterprise_ai_security.amounts.require_amount_cents()` (rejects `bool`, `float`, `str`, `< 0`) and enforce clean `amount > human_review_limit_cents` check plus `ControlPlane` policy validation. |
| **FIND-05** | Missing runtime model allowlist & LLM output secret scan | `C-MODEL-1` | Enforce `LedgerGuardControlPlane.assert_model_allowed(model_id)` before every LLM call and `guardrails.inspect_output(response.content)` on model text responses. |
| **FIND-06** | Unauthenticated `reviewer` string on `/runs/{run_id}/resume` & unvalidated `invoice_id` path | `C-APP-1`, `C-API-1` | Support `X-Approver-Token` header verified via `ControlPlane.approve()` / `TokenIssuer` (distinct same-tenant principal with `approvals:grant`, non-delegated, single-use call-bound); reject self-approval (`reviewer == "ledgerguard-agent"`); add `REQUIRE_APPROVER_TOKEN` config flag; validate `invoice_id` against `^[A-Za-z0-9._-]+$`. |
| **FIND-07** | No cryptographic hash chain in SQLite `audit_events` | `C-OBS-1` | Add migration `005_audit_hash_chain.sql` (`prev_hash`, `event_hash`, `parent_jti`), compute SHA-256 chain on every `RuntimeStore.audit()`, expose `RuntimeStore.verify_audit_chain()` and `GET /security/audit/verify`, alongside `ControlPlane.audit.verify_chain()`. |
| **FIND-08** | Missing SPIFFE IDs, tenant binding, delegation attenuation, and revocation cascade in `sessions.py` | `C-ID-1`, `C-ECO-1`, `C-ECO-2` | Extend `SessionClaims` with `tenant_id`, `agent_id`, `spiffe_id` (validated via `parse_spiffe_id`), `delegation_depth`, `parent_jti`; implement `TokenIssuer.delegate()` enforcing `policies/delegation-policy.yaml` and `TokenIssuer.revoke(jti)` with parent-to-child cascade in memory and SQLite. |
| **FIND-09** | Wildcard CORS & missing HTTP security headers in FastAPI | `C-API-1` | Restrict CORS `allow_methods` (`GET`, `POST`, `OPTIONS`) and `allow_headers` (`Content-Type`, `Authorization`, `X-Approver-Token`, `traceparent`, `tracestate`); add `X-Content-Type-Options`, `X-Frame-Options`, `Cache-Control`, and `Referrer-Policy` headers. |
| **FIND-10** | Missing `SecureRag`, `ExecutionSandbox`, kill switch, OPA Rego, and `eas-gate` CI enforcement | `C-DATA-1`, `C-EXEC-1`, `C-RES-1`, `C-AZ-2`, `C-GATE-1` | Wire `LedgerGuardControlPlane` wrapping `enterprise_ai_security.ControlPlane`, `SecureRag` (`data-classification.yaml`), `ExecutionSandbox` (empty allowlist), emergency `kill_switch`, OPA Rego tests, `security-tests/test_adversarial.py`, `Makefile` `gate` target, and `.github/workflows/ai-security-gate.yml`. |

## 3. Policy Configuration Summary
All policy files are machine-validated at startup and in CI (`eas-gate check-files --root .`):
- `policies/tool-allowlist.yaml` — `default_action: deny`, `autonomy_level: 2`, `kill_switch: false`, 13 LedgerGuard tools (3 `admin: true`), 4 approved models.
- `policies/human-approval-policy.yaml` — `amount_cents_at_or_above: 50000`, `tool_admin: true`, `disposition: ask`, `timeout_seconds: 86400`, `on_timeout: deny`.
- `policies/delegation-policy.yaml` — all 5 boolean invariants locked `true`, `max_depth: 3`, `max_ttl_seconds: 900`.
- `policies/data-classification.yaml` — `public`/`internal` (`model_export: true`), `confidential`/`restricted` (`model_export: false`).
- `policies/agent-authorization.rego` — default-deny OPA Rego mirror verified with `opa check` and `opa test`.

Control mappings are maintained in [`governance/control-matrix.yaml`](../governance/control-matrix.yaml).
