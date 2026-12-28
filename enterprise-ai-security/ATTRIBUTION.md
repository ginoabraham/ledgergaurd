# Attribution

## Original repository

This starter kit is a companion to **LedgerGuard**, the original
repository for this work:

- Repository: [ginoabraham/ledgergaurd](https://github.com/ginoabraham/ledgergaurd)
- License: MIT (`LICENSE` at the repository root)
- Copyright: 2026 ginoabraham

LedgerGuard already implements several runtime controls that this kit
generalizes: EdDSA session JWTs, a fail-closed MCP policy gateway,
scope and amount limits, untrusted-document tagging, an independent
verifier, human approval holds, and audit evidence. The kit credits
that implementation and does not replace LedgerGuard's MIT license.

See `examples/ledgerguard/` for the mapping.

## Upstream frameworks

The kit combines design patterns from the public projects below. It
does not copy their source. Optional adapters import a project only
when an operator installs it. Each project keeps its own license.

| Project | Role in this kit | License |
|---|---|---|
| [OWASP Secure Agent Playbook](https://github.com/OWASP/secure-agent-playbook) | Design-time security skills | CC-BY-4.0 |
| [Microsoft Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit) | Runtime governance wrapper pattern | MIT |
| [Agent Control Specification](https://github.com/responsibleai/agent-control-spec) | Deterministic policy decision runtime used by AGT | MIT |
| [CSA MAESTRO Threat Analyzer](https://github.com/CloudSecurityAlliance/MAESTRO) | Seven-layer threat modeling | README states MIT, Copyright (c) 2024 Distributed Apps. The GitHub tree has no LICENSE file. This kit cites the framework and copies no analyzer source. |
| [MAESTRO Threat Modeling Playbook](https://github.com/agentic-threat-modeling/MAESTRO) | Structured MAESTRO assessment | CC-BY-SA-4.0. Cited only. Not adapted, because ShareAlike forbids the kit's additional NOT FOR CLAUDE restriction. |
| [GenAI Security Advisor](https://github.com/GenAI-Security-Project/GenAI-Security-Advisor) | OWASP GenAI skill reference | Apache-2.0 |
| [SecuritySkills](https://github.com/UnitOneAI/SecuritySkills) | Community security skills | MIT |
| [GATE](https://github.com/deterministic-agents/gate) | Enterprise agent control framework | Code MIT. Documentation CC-BY-4.0, Andrew Stevens. |
| [Agentgateway](https://github.com/agentgateway/agentgateway) | LLM, MCP, and agent traffic gateway | Apache-2.0 |
| [OWASP Agent Control Standard](https://github.com/GenAI-Security-Project/agent-control-standard) | Runtime intervention dispositions | Code Apache-2.0. Docs CC-BY-SA-4.0. |
| [Open Policy Agent](https://github.com/open-policy-agent/opa) | Policy-as-code | Apache-2.0 |
| [OpenFGA](https://github.com/openfga/openfga) | Fine-grained RAG authorization | Apache-2.0 |
| [SPIFFE / SPIRE](https://github.com/spiffe/spire) | Workload identity | Apache-2.0 |
| [NVIDIA NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails) | Model guardrails | Apache-2.0 |
| [Promptfoo](https://github.com/promptfoo/promptfoo) | Adversarial evaluation | MIT |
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
