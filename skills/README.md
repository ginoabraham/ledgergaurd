# Skills catalog

This kit is skill-first. Start with the master orchestrator skill:

- [`enterprise-ai-security/SKILL.md`](enterprise-ai-security/SKILL.md)

The master skill routes assessments to specialist skills below, then routes
implementation and verification to the original kit-runtime skills and
`src/enterprise_ai_security/`. Skills are advisory—keep the runtime control
plane on the execution path.

## Original kit-runtime and standards skills (MIT)

| Skill | Path | When to use |
|---|---|---|
| `enterprise-ai-security` | `enterprise-ai-security/SKILL.md` | Master 8-step security engineering workflow and router |
| `kit-runtime-integration` | `kit-runtime-integration/SKILL.md` | Wire `ControlPlane`, `govern()`, `ModelGateway` (`model=`), and policies |
| `kit-human-approval` | `kit-human-approval/SKILL.md` | Distinct-approver `approve()`, `approvals:grant`, inclusive thresholds |
| `kit-identity-delegation` | `kit-identity-delegation/SKILL.md` | Run-bound tokens, SPIFFE IDs, `delegation-policy.yaml`, revocation cascade |
| `kit-secure-rag` | `kit-secure-rag/SKILL.md` | `SecureRag`, `data-classification.yaml`, `retrieve_for_model()`, optional OpenFGA |
| `kit-sandbox-operations` | `kit-sandbox-operations/SKILL.md` | `ExecutionSandbox`, `run_command()`, kill switch, half-open breaker probes |
| `kit-nist-atlas-review` | `kit-nist-atlas-review/SKILL.md` | NIST AI RMF 1.0 (`Govern`, `Map`, `Measure`, `Manage`) and MITRE ATLAS stage-mapping procedures |

## Vendored specialist skills (`skills/third-party/`)

Each vendored source keeps its own `LICENSE` / `LICENSE.md` and an
`UPSTREAM.md` recording the pinned commit SHA, excluded ShareAlike data or
corpus directories, and local modifications.

### OWASP Secure Agent Playbook (`CC-BY-4.0`, pinned `65d4efd`)

Path prefix: `third-party/owasp-secure-agent-playbook/` (includes matching `plays/` and `templates/`).

| Skill | Path | Domain |
|---|---|---|
| `agent-security-audit` | `ai-security-skills/skills/agent-security-audit/SKILL.md` | Primary agent config & permission audit |
| `llm-risk-assess` | `ai-security-skills/skills/llm-risk-assess/SKILL.md` | Primary OWASP LLM Top 10 assessment |
| `agentic-ai-risk-assess` | `ai-security-skills/skills/agentic-ai-risk-assess/SKILL.md` | Primary OWASP Agentic Top 10 (2026) assessment |
| `mcp-server-review` | `ai-security-skills/skills/mcp-server-review/SKILL.md` | MCP server security review |
| `prompt-injection-test` | `ai-security-skills/skills/prompt-injection-test/SKILL.md` | Red-team prompt-injection taxonomy (Arcanum CC-BY-4.0) |
| `multi-agentic-threat-model` | `ai-security-skills/skills/multi-agentic-threat-model/SKILL.md` | Multi-agent CSA MAESTRO 7-layer checklist |
| `ai-security-verification` | `ai-security-skills/skills/ai-security-verification/SKILL.md` | AISVS 13-category verification checklist |
| `secrets-scan` | `code-security-skills/skills/secrets-scan/SKILL.md` | Hardcoded credentials and token scan |
| `sca-audit` | `code-security-skills/skills/sca-audit/SKILL.md` | Dependency / CVE audit |
| `code-review-security` | `code-security-skills/skills/code-review-security/SKILL.md` | Security-focused code review |

### SecuritySkills (`MIT`, pinned `70bc259`)

Path prefix: `third-party/securityskills/` (includes `schemas/finding.schema.json`).

| Skill | Path | Domain |
|---|---|---|
| `prompt-injection` | `skills/ai-security/prompt-injection/SKILL.md` | Code & architecture review (complements red-team `prompt-injection-test`) |
| `ai-data-privacy` | `skills/ai-security/ai-data-privacy/SKILL.md` | PII, retention, memorization, and AI privacy review |
| `model-supply-chain` | `skills/ai-security/model-supply-chain/SKILL.md` | Model provenance, fine-tuning lineage, and supply-chain review |

*Deduplication note:* SecuritySkills' `agent-security`, `agentic-top-10`, and
`llm-top-10` are intentionally omitted because OWASP Secure Agent Playbook's
`agent-security-audit`, `agentic-ai-risk-assess`, and `llm-risk-assess` serve
as the primary skills for those domains.

### GenAI Security Advisor (`Apache-2.0`, pinned `64ac29c`)

| Skill | Path | Domain |
|---|---|---|
| `genai-security-advisor` | `third-party/genai-security-advisor/SKILL.md` | Official URL lookup into OWASP GenAI Security Project research (upstream CC-BY-SA-4.0 `corpus/` excluded) |

## References

Original concise reference sheets live next to the master skill:

- `enterprise-ai-security/references/maestro.md`
- `enterprise-ai-security/references/owasp-agentic-top10.md`
- `enterprise-ai-security/references/nist-ai-rmf.md`
- `enterprise-ai-security/references/zero-trust.md`
- `enterprise-ai-security/references/mcp-security.md`
- `enterprise-ai-security/references/aisvs.md`
