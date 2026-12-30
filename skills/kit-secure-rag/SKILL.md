---
name: kit-secure-rag
description: >
  Enforce tenant isolation, reader permissions, data-classification.yaml
  scopes, model-export restrictions, and untrusted-document wrapping in
  RAG pipelines using SecureRag and ControlPlane.
license: MIT
---

# Kit Secure RAG

Use this skill when connecting vector stores, document stores, or uploaded
files to an LLM or agent pipeline.

## Procedure

1. **Define classifications in `policies/data-classification.yaml`.**
   Map every classification (`public`, `internal`, `confidential`,
   `restricted`, or custom tiers) to a required `rag_scope` and boolean
   `model_export`. Unknown classifications default-deny at runtime.
2. **Load classifications into `SecureRag`.** `ControlPlane` loads
   `data-classification.yaml` next to `policy_path` automatically when no
   custom `rag` instance is passed. If you pass a custom `SecureRag`, pass
   `classification_policy_path=...` so custom policies stay aligned.
3. **Check authorization before returning context.**
   - Route retrieval through `plane.retrieve()` for caller display or
     `plane.retrieve_for_model()` before forwarding text to an LLM.
   - Ensure `document.tenant_id == claims.tenant_id` and either
     `document.readers` or `write_tuple()` grants access using namespaced
     principals (`user:<subject>` or `agent:<agent_id>`); bare unprefixed
     entries match `claims.subject` only so an `agent_id` cannot collide with
     another user's `subject`.
   - Keep external retrieval errors generic (`document is not accessible`)
     so missing and cross-tenant document IDs cannot be enumerated.
4. **Prevent uninspected model exports.** Pass `document=<Document>` (not
   raw `untrusted_document=document.body`) to `plane.complete()` so
   `ControlPlane` runs `SecureRag.authorize_document()` (tenant, reader/tuple,
   and `rag_scope`), enforces `model_export: true`, and wraps the body in
   `<untrusted_document>` tags via `guardrails.wrap_untrusted()`. Never pass
   both `document` and `untrusted_document` in the same call.
5. **Optional OpenFGA side path.** `SecureRag` is in-memory by default. If
   you deploy OpenFGA, use `runtime/secure-rag/authorization-model.fga`
   and `adapters.openfga.check(..., require_tls=True)` and treat errors or
   non-boolean responses as denials.
6. **Verify.** Test cross-tenant access, missing reader, case-variant
   classification (`Restricted`), unknown classification, confidential
   `retrieve_for_model()` denial, and prompt-injection payloads inside
   retrieved documents.
