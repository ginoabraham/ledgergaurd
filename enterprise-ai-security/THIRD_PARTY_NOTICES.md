# Third-party notices

The Enterprise AI Security Starter Kit is original software. It
integrates with the projects below by configuration, optional import,
or citation. No upstream source tree is vendored in this directory.

If an operator installs an upstream package, that package remains
under its own license. The kit's NOT FOR CLAUDE license does not
relicense those packages.

## Runtime and policy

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
- Use in this kit: original implementation of allow, deny, modify, ask, and defer dispositions

### GATE
- Source: https://github.com/deterministic-agents/gate
- Code license: MIT
- Documentation license: CC-BY-4.0, Andrew Stevens
- Use in this kit: control mapping in `governance/control-matrix.yaml`

## Design-time skills and frameworks

### OWASP Secure Agent Playbook
- Source: https://github.com/OWASP/secure-agent-playbook
- License: CC-BY-4.0
- Use in this kit: cited as the closest public skill collection. Kit skills are original text.

### CSA MAESTRO Threat Analyzer
- Source: https://github.com/CloudSecurityAlliance/MAESTRO
- License: README states MIT, Copyright (c) 2024 Distributed Apps. No LICENSE file is present in the repository tree.
- Framework: CSA MAESTRO, Ken Huang / Cloud Security Alliance
- Use in this kit: original seven-layer threat-model template. No analyzer source is copied.

### MAESTRO Threat Modeling Playbook
- Source: https://github.com/agentic-threat-modeling/MAESTRO
- License: CC-BY-SA-4.0
- Use in this kit: citation only. The playbook is not adapted or redistributed.

### GenAI Security Advisor
- Source: https://github.com/GenAI-Security-Project/GenAI-Security-Advisor
- License: Apache-2.0
- Use in this kit: citation

### SecuritySkills
- Source: https://github.com/UnitOneAI/SecuritySkills
- License: MIT
- Use in this kit: citation

### OWASP AISVS
- Source: https://github.com/OWASP/AISVS
- License: CC-BY-SA-4.0
- Use in this kit: original verification checklist that cites AISVS. AISVS requirement text is not copied.

## Original repository

### LedgerGuard
- Source: https://github.com/ginoabraham/ledgergaurd
- License: MIT
- Copyright: 2026 ginoabraham
- Use in this kit: reference application and source of the fail-closed gateway pattern
