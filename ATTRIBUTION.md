# Attribution

## Related prior work

This kit credits **LedgerGuard** as related prior work:

- Repository: [ginoabraham/ledgergaurd](https://github.com/ginoabraham/ledgergaurd)
- License: MIT
- Copyright: 2026 ginoabraham

LedgerGuard remains under the MIT License. This kit does not
relicense that repository.

## Upstream frameworks and skills

The kit does not vendor upstream agent framework source code; optional
runtime adapters import those packages only when an operator installs
them. Permissively licensed specialist skills are vendored under
`skills/third-party/` with pinned commit SHAs, licenses, and change
notes in each `UPSTREAM.md`. ShareAlike (`CC-BY-SA-4.0`) data packs
and corpora are excluded. Each project keeps its own license.

| Project | Role in this kit | License |
|---|---|---|
| [OWASP Secure Agent Playbook](https://github.com/OWASP/secure-agent-playbook) | Vendored AI & code security skills, plays, and templates (pinned `65d4efd`; `data/` and `scripts/` excluded) | CC-BY-4.0 |
| [Arcanum Prompt Injection Taxonomy](https://github.com/Arcanum-Sec/arc_pi_taxonomy) | Attack intent, technique, and evasion taxonomy used in vendored OWASP `prompt-injection-test` (Jason Haddix, Arcanum Information Security) | CC-BY-4.0 |
| [Microsoft Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit) | Optional runtime governance wrapper adapter | MIT |
| [Agent Control Specification](https://github.com/responsibleai/agent-control-spec) | Deterministic policy decision runtime used by AGT | MIT |
| [CSA MAESTRO Threat Analyzer](https://github.com/CloudSecurityAlliance/MAESTRO) | Seven-layer threat modeling | README states MIT, Copyright (c) 2024 Distributed Apps. The GitHub tree has no LICENSE file. This kit cites the framework and copies no analyzer source. |
| [MAESTRO Threat Modeling Playbook](https://github.com/agentic-threat-modeling/MAESTRO) | Structured MAESTRO assessment | CC-BY-SA-4.0. Cited only. Not adapted. |
| [GenAI Security Advisor](https://github.com/GenAI-Security-Project/GenAI-Security-Advisor) | Vendored/adapted research lookup `SKILL.md` (pinned `64ac29c`; CC-BY-SA-4.0 `corpus/` and `scripts/` excluded) | Apache-2.0 |
| [SecuritySkills](https://github.com/UnitOneAI/SecuritySkills) | Vendored non-overlapping AI skills and `finding.schema.json` (pinned `70bc259`) | MIT |
| [GATE](https://github.com/deterministic-agents/gate) | Enterprise agent control framework | Code MIT. Documentation CC-BY-4.0, Andrew Stevens. |
| [Agentgateway](https://github.com/agentgateway/agentgateway) | LLM, MCP, and agent traffic gateway | Apache-2.0 |
| [OWASP Agent Control Standard](https://github.com/GenAI-Security-Project/agent-control-standard) | Runtime intervention dispositions (`allow`, `deny`, `ask` emitted; `modify`, `defer` reserved) | Code Apache-2.0. Docs CC-BY-SA-4.0. |
| [Open Policy Agent](https://github.com/open-policy-agent/opa) | Optional policy-as-code adapter & Rego template | Apache-2.0 |
| [OpenFGA](https://github.com/openfga/openfga) | Optional fine-grained RAG authorization adapter & model template | Apache-2.0 |
| [SPIFFE / SPIRE](https://github.com/spiffe/spire) | Optional workload identity integration & SPIFFE ID helper | Apache-2.0 |
| [NVIDIA NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails) | Optional model guardrails adapter | Apache-2.0 |
| [Promptfoo](https://github.com/promptfoo/promptfoo) | Optional adversarial evaluation CLI config | MIT |
| [OWASP AISVS](https://github.com/OWASP/AISVS) | AI security verification requirements | CC-BY-SA-4.0. Cited and summarized. Requirement text is not copied. |

## Standards

OWASP Top 10 for LLM Applications, OWASP Top 10 for Agentic
Applications, OWASP AISVS, NIST AI RMF, MITRE ATLAS, and CSA MAESTRO
are cited as public frameworks. This kit writes original control
mappings. It does not reproduce those publications.

## What this kit is not

This kit is not an official release of OWASP, CSA, Microsoft, NVIDIA,
OpenAI, or any upstream project. Coverage claims published by those
projects are project-reported, not independent certifications.
