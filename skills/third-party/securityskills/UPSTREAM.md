# Upstream provenance — SecuritySkills

- **Source repository:** https://github.com/UnitOneAI/SecuritySkills
- **Pinned commit SHA:** `70bc259bb01abb3015ad2ad859ad5253cbf0bcab`
- **License:** MIT License, Copyright (c) 2025 UnitOne.ai. See `LICENSE`.

## Vendored paths

- `schemas/finding.schema.json` (kept at the matching relative path so `../../../schemas/finding.schema.json` links resolve)
- `skills/ai-security/prompt-injection/SKILL.md` (code & architecture review; complements OWASP `prompt-injection-test` red-team taxonomy)
- `skills/ai-security/ai-data-privacy/SKILL.md`
- `skills/ai-security/model-supply-chain/SKILL.md`

## Excluded paths (deduplication and scope)

- `skills/ai-security/agent-security`, `agentic-top-10`, and `llm-top-10`: omitted as primary duplicates of OWASP Secure Agent Playbook's `agent-security-audit`, `agentic-ai-risk-assess`, and `llm-risk-assess`.
- Non-AI categories, `scripts/`, and `tests/`.

## Modifications made

1. Added `license: MIT` to the YAML frontmatter of each vendored `SKILL.md` file.
