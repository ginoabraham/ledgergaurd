# Upstream provenance — OWASP Secure Agent Playbook

- **Source repository:** https://github.com/OWASP/secure-agent-playbook
- **Pinned commit SHA:** `65d4efd2cd0b081d52101e9708792b944e4ddebb`
- **License:** Creative Commons Attribution 4.0 International (`CC-BY-4.0`). See `LICENSE.md` and `UPSTREAM_THIRD_PARTY_NOTICES.md`.
- **Additional upstream credit inside vendored files:** Arcanum Prompt Injection Taxonomy (`https://github.com/Arcanum-Sec/arc_pi_taxonomy`, Jason Haddix, Arcanum Information Security, `CC-BY-4.0`), used by `prompt-injection-test` and `plays/prompt-injection-testing.md`.

## Vendored paths

- `ai-security-skills/skills/`: `agent-security-audit`, `llm-risk-assess`, `agentic-ai-risk-assess`, `mcp-server-review`, `prompt-injection-test`, `multi-agentic-threat-model`, `ai-security-verification`
- `ai-security-skills/plays/`: matching procedural playbooks for the 7 AI skills above
- `ai-security-skills/templates/`: `finding.md`, `report.md`
- `code-security-skills/skills/`: `secrets-scan`, `sca-audit`, `code-review-security`
- `code-security-skills/plays/`: `secrets-scan.md`, `sca-audit.md`, `code-review-security.md`
- `code-security-skills/templates/`: `finding.md`, `report.md`

## Excluded paths

- `data/` (`data/aisvs/`, `data/llm-top10/`, `data/opencre/`): excluded so ShareAlike (`CC-BY-SA-4.0`) requirement text and large extracted datasets are not copied into this kit.
- `plugins/code-security-skills/data/`: excluded for the same reason (`asvs/`, `masvs/`, `mastg/`, `fiasse/`).
- `scripts/` and `examples/`: excluded to avoid vendoring extraction scripts or mobile fixtures.
- `agents/` and non-AI-relevant code skills (`mobile-code-review`, `iac-security-review`, `web-security-review`, etc.).

## Modifications made

1. `ai-security-skills/skills/llm-risk-assess/SKILL.md`: removed `allowed-tools: Read, Grep, Glob, Bash, WebFetch, Agent` so the skill does not pre-approve shell, network, or subagent tools, and added `license: CC-BY-4.0`.
2. `ai-security-skills/templates/{finding,report}.md` and `code-security-skills/templates/{finding,report}.md`: replaced dangling local `data/opencre/` path notes with `https://www.opencre.org`.
3. `code-security-skills/plays/code-review-security.md`: replaced dangling local `data/asvs/V*.md` references with `ASVS V*` and linked to the official OWASP ASVS project URL.
4. Rewrote `plays/` and `templates/` links in all 10 vendored `SKILL.md` files to `../../plays/` and `../../templates/` so they resolve relative to each `SKILL.md`, changed `templates/finding.md` to `finding.md` inside both `templates/report.md` files, and added an explicit `../../plays/multi-agentic-threat-model.md` pointer in `multi-agentic-threat-model/SKILL.md`.
