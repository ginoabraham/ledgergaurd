# Third-party notices

The Enterprise AI Security Kit combines original software and skills
with permissively licensed specialist skills vendored under
`skills/third-party/`. Upstream agent framework source trees are not
vendored in this repository; optional adapters import them only when
installed separately. ShareAlike (`CC-BY-SA-4.0`) data packs and
corpora are excluded.

If an operator installs an upstream package, that package remains
under its own license. Vendored skills remain under their upstream
licenses. The kit's MIT license does not relicense those works.

## Runtime dependencies

Installed automatically with this package under their own licenses:

### PyYAML
- Source: https://pyyaml.org/ (https://github.com/yaml/pyyaml)
- License: MIT
- Use in this kit: parsing policy YAML files (`tool-allowlist.yaml`, `human-approval-policy.yaml`, `delegation-policy.yaml`, `data-classification.yaml`)

### PyJWT
- Source: https://github.com/jpadilla/pyjwt
- License: MIT
- Use in this kit: HS256 session token signing and verification in `identity.TokenIssuer`

## Runtime and policy (optional integrations)

### Microsoft Agent Governance Toolkit
- Source: https://github.com/microsoft/agent-governance-toolkit
- License: MIT
- Copyright: Microsoft Corporation
- Use in this kit: optional adapter for `agentmesh.governance.govern`

### Agent Control Specification
- Source: https://github.com/responsibleai/agent-control-spec
- License: MIT
- Use in this kit: cited as the policy decision runtime used by AGT

### Open Policy Agent
- Source: https://github.com/open-policy-agent/opa
- License: Apache-2.0
- Use in this kit: original Rego policies in `policies/`; optional OPA HTTP adapter

### OpenFGA
- Source: https://github.com/openfga/openfga
- License: Apache-2.0
- Use in this kit: original authorization model; optional OpenFGA HTTP adapter

### SPIFFE / SPIRE
- Source: https://github.com/spiffe/spire
- License: Apache-2.0
- Use in this kit: SPIFFE ID parsing and a local identity issuer for development

### Agentgateway
- Source: https://github.com/agentgateway/agentgateway
- License: Apache-2.0
- Use in this kit: original gateway configuration template

### NVIDIA NeMo Guardrails
- Source: https://github.com/NVIDIA-NeMo/Guardrails
- License: Apache-2.0
- Use in this kit: original input and output filters; optional NeMo adapter

### Promptfoo
- Source: https://github.com/promptfoo/promptfoo
- License: MIT
- Use in this kit: original evaluation config that an operator may run with Promptfoo

### OWASP Agent Control Standard
- Source: https://github.com/GenAI-Security-Project/agent-control-standard
- Code license: Apache-2.0
- Documentation license: CC-BY-SA-4.0
- Use in this kit: `ControlPlane` currently emits `allow`, `deny`, and `ask` dispositions; `modify` and `defer` are declared in `models.Disposition` / `adapters/acs.py` as reserved names and are not emitted by the local runtime.

### GATE
- Source: https://github.com/deterministic-agents/gate
- Code license: MIT
- Documentation license: CC-BY-4.0, Andrew Stevens
- Use in this kit: control mapping in `governance/control-matrix.yaml`

## Design-time skills and frameworks

### OWASP Secure Agent Playbook
- Source: https://github.com/OWASP/secure-agent-playbook
- Pinned commit: `65d4efd2cd0b081d52101e9708792b944e4ddebb`
- License: CC-BY-4.0
- Use in this kit: vendored under `skills/third-party/owasp-secure-agent-playbook/` (`ai-security-skills/` and 3 `code-security-skills/` plus matching `plays/` and `templates/`). Upstream `data/` (`CC-BY-SA-4.0` AISVS/ASVS/LLM Top 10/OpenCRE extracts) and `scripts/` are excluded. See `UPSTREAM.md` for local adaptations (`allowed-tools` stripped, `license` added, `data/opencre/` and `data/asvs/` paths rewritten to official URLs, `plays/` and `templates/` paths rewritten relative to each `SKILL.md`, and MAESTRO play link added).

### Arcanum Prompt Injection Taxonomy
- Source: https://github.com/Arcanum-Sec/arc_pi_taxonomy
- Author: Jason Haddix, Arcanum Information Security
- License: CC-BY-4.0
- Use in this kit: attack intent, technique, and evasion taxonomy incorporated into the vendored OWASP `prompt-injection-test` skill and `plays/prompt-injection-testing.md`.

### CSA MAESTRO Threat Analyzer
- Source: https://github.com/CloudSecurityAlliance/MAESTRO
- License: README states MIT, Copyright (c) 2024 Distributed Apps. No LICENSE file is present in the repository tree.
- Framework: CSA MAESTRO, Ken Huang / Cloud Security Alliance
- Use in this kit: original seven-layer threat-model template and references. No analyzer source is copied.

### MAESTRO Threat Modeling Playbook
- Source: https://github.com/agentic-threat-modeling/MAESTRO
- License: CC-BY-SA-4.0
- Use in this kit: citation only. The playbook is not adapted or redistributed.

### GenAI Security Advisor
- Source: https://github.com/GenAI-Security-Project/GenAI-Security-Advisor
- Pinned commit: `64ac29cdfb659551a77ebf5a18758d8a8dc4978f`
- Author: Scott Clinton (OWASP GenAI Security Project)
- License: Apache-2.0 (upstream has no `NOTICE` file)
- Use in this kit: adapted `SKILL.md` vendored at `skills/third-party/genai-security-advisor/SKILL.md`. Upstream `corpus/` (mostly `CC-BY-SA-4.0`) and `scripts/` are excluded; references were rewritten to official URLs. See `UPSTREAM.md`.

### SecuritySkills
- Source: https://github.com/UnitOneAI/SecuritySkills
- Pinned commit: `70bc259bb01abb3015ad2ad859ad5253cbf0bcab`
- License: MIT, Copyright (c) 2025 UnitOne.ai
- Use in this kit: vendored non-overlapping AI skills (`prompt-injection`, `ai-data-privacy`, `model-supply-chain`) and `schemas/finding.schema.json` under `skills/third-party/securityskills/`. `license: MIT` was added to frontmatter; duplicate top-10/agent skills were omitted. See `UPSTREAM.md`.

### OWASP AISVS
- Source: https://github.com/OWASP/AISVS
- License: CC-BY-SA-4.0
- Use in this kit: original verification checklist that cites AISVS. AISVS requirement text is not copied.

## Related prior work

### LedgerGuard
- Source: https://github.com/ginoabraham/ledgergaurd
- License: MIT
- Copyright: 2026 ginoabraham
- Use in this kit: credited related prior work. This kit does not vendor LedgerGuard source.
