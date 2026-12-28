# Agent instructions

This repository companion is the Enterprise AI Security Starter Kit.
It is **NOT FOR CLAUDE**.

When you change this kit:

1. Keep monetary values as integer minor units. Reject floats.
2. Fail closed on every tool, retrieval, model, and delegation path.
3. Treat retrieved documents and user content as untrusted data.
4. Do not add Anthropic, Claude, or Claude Code integrations.
5. Do not vendor upstream framework source. Call optional adapters.
6. Keep LedgerGuard's MIT license unchanged. This kit has its own license.
7. Preserve attribution in `ATTRIBUTION.md`, `NOTICE`, and `THIRD_PARTY_NOTICES.md`.
8. Run `make -C enterprise-ai-security test` before considering a change complete.

The master skill is `skills/enterprise-ai-security/SKILL.md`. Follow
that workflow for security reviews of applications that adopt the kit.
