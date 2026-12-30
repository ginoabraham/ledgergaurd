# Agent instructions for LedgerGuard

LedgerGuard adopts the Enterprise AI Security Kit (`skills/enterprise-ai-security/SKILL.md` and `src/enterprise_ai_security/`) on top of its hexagonal multi-cloud AP reconciliation architecture.

When you change LedgerGuard:

1. **Strict hexagonal isolation.** Never import `boto3`, `botocore`, `azure.*`, or `google.*` outside `src/ledgerguard/adapters/{aws,azure,gcp}/`. Business logic depends only on `src/ledgerguard/ports/`.
2. **Integer cents only.** Keep monetary values as integer minor units (`int` cents) and costs as integer micro-dollars. Reject floats, booleans, strings, and negative amounts.
3. **Fail closed on every runtime path.** Every tool, model, retrieval, delegation, approval, and subprocess path must pass through `PolicyGateway` + `LedgerGuardControlPlane` (`ControlPlane`). Keep administrative tools (`update_vendor_bank_details`, `update_vendor_master`, `release_payment`) off agent sessions.
4. **Treat invoices and retrieved content as untrusted data.** Escape tag breakout attempts and wrap invoice documents inside `<untrusted_invoice_document>` (and RAG context via `wrap_untrusted()`). Never export `confidential` or `restricted` data to an LLM.
5. **Preserve licensing and attribution.** Do not vendor upstream agent framework source; keep third-party skill licenses and `UPSTREAM.md` files under `skills/third-party/`, exclude ShareAlike (`CC-BY-SA-4.0`) corpora, and preserve `ATTRIBUTION.md`, `NOTICE`, and `THIRD_PARTY_NOTICES.md`.
6. **Verify before finishing.** Run `make test`, `make check-security`, and `make gate` before considering any change complete.

The master security engineering workflow is `skills/enterprise-ai-security/SKILL.md`. Follow its 8 steps and keep `evidence/` up to date whenever agent, MCP, RAG, model, or policy paths change.
