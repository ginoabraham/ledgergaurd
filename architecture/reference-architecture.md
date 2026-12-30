# Reference Architecture — LedgerGuard with Enterprise AI Security Kit

LedgerGuard pairs a cloud-portable hexagonal accounts-payable reconciliation engine with the
Enterprise AI Security Kit's independent runtime control plane.

## Layered Control Flow

```mermaid
flowchart TB
    INV["Vendor Invoice (Untrusted Data)"] --> API["FastAPI Ingestion\npath validation, security headers, CORS"]
    API --> OS["Cloud Object Storage\n(S3 / Azure Blob / GCS)"]
    API --> MQ["Cloud Message Queue\n(SQS / Queue Storage / Pub/Sub)"]
    MQ --> W["Worker -> ReconciliationEngine"]
    W --> R{"DuckDB 3-Way Match Router"}
    R -- "Clean match (0 LLM calls)" --> TB[("TigerBeetle Ledger\nLINKED / PENDING")]
    R -- "Exception" --> CP["LedgerGuardControlPlane\n(Enterprise AI Security Kit)"]
    CP --> MG["ModelGateway\nallowed_models + output secret scan"]
    MG --> LLM["LLMPort (Mock / Claude)\n<untrusted_invoice_document> tag-escaped"]
    CP --> RAG["SecureRag\ntenant + reader + data-classification.yaml"]
    LLM --> GW["FastMCP PolicyGateway\nEdDSA + SPIFFE + tool-allowlist.yaml + integer cents"]
    GW --> V["Deterministic EntryVerifier\nbalanced, CoA allowlist, provenance"]
    V -- "< $500.00" --> TB
    V -- ">= $500.00..$10,000.00" --> HOLD["TigerBeetle 24h PENDING Hold"]
    HOLD --> HITL["Distinct Human Approver\n(approvals:grant, single-use call-bound)"]
    HITL --> TB
    GW --> AUD["SHA-256 Hash-Chained Audit Log\n(SQLite + ControlPlane) -> AES-256-GCM WORM"]
```

## Core Components
- **Identity Plane:** `src/ledgerguard/core/sessions.py` (EdDSA Ed25519 run-bound JWTs with SPIFFE IDs, tenant binding, and cascading revocation) + `src/enterprise_ai_security/identity.py`.
- **Policy & Tool Gateway:** `src/ledgerguard/core/mcp_gateway.py` (FastMCP) backed by `src/ledgerguard/core/security_control_plane.py` (`ControlPlane` enforcing `policies/tool-allowlist.yaml`, `human-approval-policy.yaml`, `delegation-policy.yaml`, `data-classification.yaml`).
- **Model Gateway:** `ModelGateway` allowlisting approved LLM IDs and scanning model outputs for credential leakage, complemented by `runtime/model-gateway/agentgateway.yaml` for production egress proxy deployment.
- **Deterministic Verifier & Ledger:** `EntryVerifier` + TigerBeetle idempotent 128-bit transfer IDs and two-phase `PENDING` holds.
- **Observability & Tamper-Evident Audit:** OpenTelemetry traces, Prometheus metrics, PII-redacted structlog JSON logs, SHA-256 hash-chained `audit_events` (`verify_audit_chain()`), and AES-256-GCM encrypted 7-year WORM audit bundles.
