# Threat Model Summary — LedgerGuard (MAESTRO + OWASP + MITRE ATLAS)

Full detailed threat analysis and evidence live in [`evidence/threat-model.md`](../evidence/threat-model.md).

## CSA MAESTRO 7-Layer Mapping

| Layer | LedgerGuard Surface | Primary Threats | Enforced Runtime Controls |
|---|---|---|---|
| **1. Foundation Models** | `MockLLMAdapter`, `ClaudeLLMAdapter` | Unlisted shadow model use, prompt injection compliance, secret regurgitation | `ModelGateway` allowlist (`policies/tool-allowlist.yaml`), `inspect_output()` secret filter, `agentgateway.yaml` |
| **2. Data Operations** | Vendor invoices, DuckDB ERP, `SecureRag`, SQLite checkpoints | Indirect prompt injection via `raw_text_notes`, tag breakout, cross-tenant retrieval, confidential banking data export to LLM | `render_invoice_document()` tag-breakout stripping, `SecureRag` tenant+reader checks, `data-classification.yaml` (`model_export: false`), `redact_value()` |
| **3. Agent Frameworks** | `ReconciliationEngine`, FastMCP `PolicyGateway`, `EntryVerifier` | Unauthorized tool invocation, admin tool abuse (`update_vendor_bank_details`, `release_payment`), float/negative monetary injection, self-approval | Default-deny `tool-allowlist.yaml`, argument allowlist, `admin: true` denial, `require_amount_cents()`, `EntryVerifier`, distinct-approver `ControlPlane.approve()` |
| **4. Deployment & Infrastructure** | FastAPI, Worker, Docker container, Terraform (AWS/Azure/GCP) | Path traversal in `invoice_id`, overly broad CORS, arbitrary subprocess execution, container privilege escalation | Strict `invoice_id` validation, scoped CORS & security headers, `ExecutionSandbox` (empty allowlist), non-root `USER 10001:10001` |
| **5. Evaluation & Observability** | OTel traces, Prometheus, SQLite `audit_events`, WORM bundles, CI gates | Audit log tampering, PII leakage in logs/traces, runaway token/cost loops, security regression on release | SHA-256 hash-chained `audit_events` + `AuditLog`, PII redaction processor, FinOps budget kill switches, `eas-gate` CI release gate |
| **6. Security & Compliance** | EdDSA `TokenIssuer`, OPA Rego, `human-approval-policy.yaml` | Forged/replayed/cross-run JWTs, policy weakening, unauthenticated approval bypass | Ed25519 asymmetric verification, SQLite `jti` run binding, cascading revocation, fail-closed YAML/Rego policy loaders |
| **7. Agent Ecosystem** | Multi-agent delegation, MCP network clients, third-party skills | Scope/amount escalation across delegated sub-agents, malicious/unverified skills or dependencies | `delegation-policy.yaml` invariants, SPIFFE trust-domain binding, pinned third-party skill SHAs, `pip-audit` + CycloneDX SBOM |
