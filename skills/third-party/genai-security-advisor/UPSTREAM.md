# Upstream provenance — GenAI Security Advisor

- **Source repository:** https://github.com/GenAI-Security-Project/GenAI-Security-Advisor
- **Pinned commit SHA:** `64ac29cdfb659551a77ebf5a18758d8a8dc4978f`
- **Author:** Scott Clinton (OWASP GenAI Security Project)
- **License:** Apache License 2.0 (`Apache-2.0`). See `LICENSE`. Upstream has no `NOTICE` file.

## Vendored paths

- `SKILL.md` (adapted from `skills/genai-security-advisor/SKILL.md`)

## Excluded paths

- `corpus/` and `corpus/MANIFEST.yaml`: excluded because upstream `corpus/` documents are mostly `CC-BY-SA-4.0` or linked with unconfirmed licensing.
- `scripts/` and `docs/`.

## Modifications made

1. Added an adaptation notice stating that `corpus/` and `scripts/` are intentionally excluded.
2. Rewrote local `corpus/` path references and `corpus/MANIFEST.yaml` instructions to point to official OWASP GenAI Security Project URLs (`https://genai.owasp.org/` and `https://github.com/GenAI-Security-Project/GenAI-LLM-Top10`).
3. Removed references to `WebFetch` tool-specific instructions and local PDF page-range reads, and cross-referenced this kit's master skill, MCP review skill, and `governance/incident-response.md`.
