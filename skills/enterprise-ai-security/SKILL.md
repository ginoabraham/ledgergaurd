---
name: enterprise-ai-security
description: >
  Structured security engineering workflow for enterprise AI systems.
  Discover architecture, classify risk, threat-model with MAESTRO,
  implement runtime controls, verify, and produce audit evidence.
license: MIT
---

# Enterprise AI Security

Use this skill when designing, reviewing, or changing an AI agent,
MCP server, RAG pipeline, or model gateway.

This skill is advisory. Runtime enforcement lives in
`src/enterprise_ai_security/` and must stay on the execution path.
A skill cannot guarantee that a model follows instructions.

This skill belongs to the generic kit:
https://github.com/ginoabraham/enterprise-ai-security-kit

## Workflow

Complete every step. Write evidence files under `evidence/` in the
target project.

### 1. Discover the architecture

Identify models, agents, tools, MCP servers, data stores, identities,
queues, and external dependencies. Record trust boundaries.

Run:
- `skills/enterprise-ai-security/scripts/discover_architecture.py`
- `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/agent-security-audit/SKILL.md`
- `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/mcp-server-review/SKILL.md`

Output: `evidence/architecture-inventory.md`

### 2. Classify risk

Determine data sensitivity, autonomy level, business impact, tenant
model, and which actions need human approval.

Run:
- `skills/third-party/securityskills/skills/ai-security/ai-data-privacy/SKILL.md`
- `skills/third-party/securityskills/skills/ai-security/model-supply-chain/SKILL.md`
- `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/llm-risk-assess/SKILL.md`
- `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/agentic-ai-risk-assess/SKILL.md`
- `skills/third-party/genai-security-advisor/SKILL.md` (official OWASP GenAI lookup)

Output: `evidence/risk-classification.md`

### 3. Generate the threat model

Apply the seven MAESTRO layers, STRIDE, OWASP LLM and Agentic risks,
and MITRE ATLAS stages. Use `references/maestro.md` and
`architecture/threat-model.md`.

Run:
- `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/multi-agentic-threat-model/SKILL.md` (and its play)
- `skills/kit-nist-atlas-review/SKILL.md` (Part B: MITRE ATLAS stages)
- `skills/third-party/securityskills/skills/ai-security/prompt-injection/SKILL.md` (static architecture/code review)

Output: `evidence/threat-model.md`

### 4. Design security controls

Select identity, authorization, data, execution, and observability
controls. Prefer independent runtime enforcement over prompt rules.
Map controls in `governance/control-matrix.yaml`.

Run:
- `skills/kit-runtime-integration/SKILL.md`
- `skills/third-party/securityskills/skills/ai-security/prompt-injection/SKILL.md`
- `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/agentic-ai-risk-assess/SKILL.md`
- `skills/third-party/genai-security-advisor/SKILL.md` (cross-framework lookup)

Output: `evidence/control-design.md`

### 5. Implement security

Generate or update middleware, policy files, validation logic, and
governed tool wrappers using the original kit-runtime skills:
- `skills/kit-runtime-integration/SKILL.md`
- `skills/kit-human-approval/SKILL.md`
- `skills/kit-identity-delegation/SKILL.md`
- `skills/kit-secure-rag/SKILL.md`
- `skills/kit-sandbox-operations/SKILL.md`

Default deny. Fail closed. Keep administrative tools off agent sessions.
Bind every tool call to a verified session.

### 6. Verify the implementation

Run `make test`, `make lint`, and the cases under `security-tests/`.
Assess the AISVS-oriented checklist in `references/aisvs.md` without
copying AISVS requirement text; record pass, fail, or not applicable
with evidence.

Run:
- `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/prompt-injection-test/SKILL.md` (active red-team taxonomy)
- `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/ai-security-verification/SKILL.md` (AISVS checklist)
- `skills/third-party/owasp-secure-agent-playbook/code-security-skills/skills/secrets-scan/SKILL.md`
- `skills/third-party/owasp-secure-agent-playbook/code-security-skills/skills/sca-audit/SKILL.md`
- `skills/third-party/owasp-secure-agent-playbook/code-security-skills/skills/code-review-security/SKILL.md`

Output: `evidence/verification.md`

### 7. Enforce release gates

Run `make gate`. Block deployment when mandatory controls fail.
A CI gate does not replace runtime enforcement.

Run:
- `skills/third-party/owasp-secure-agent-playbook/code-security-skills/skills/sca-audit/SKILL.md`
- `skills/third-party/owasp-secure-agent-playbook/code-security-skills/skills/secrets-scan/SKILL.md`
- `skills/kit-sandbox-operations/SKILL.md` (kill-switch and breaker readiness)

### 8. Generate security evidence

Produce architecture decisions, findings, residual risks, NIST AI RMF
status, ATLAS mappings, and the audit chain summary.

Run:
- `skills/kit-nist-atlas-review/SKILL.md` (Part A: NIST AI RMF Govern/Map/Measure/Manage)
- `skills/third-party/genai-security-advisor/SKILL.md` (taxonomy citations)
- Verify `plane.audit.verify_chain()` and format findings using
  `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/templates/finding.md`
  or `skills/third-party/securityskills/schemas/finding.schema.json`.

Output: `evidence/security-evidence.md`

## Specialist skill catalog

Route each task to the matching skill (see `skills/README.md` for
licenses and pinned upstream SHAs):

### Original kit-runtime and standards skills (MIT)

- `skills/kit-runtime-integration/SKILL.md` — wire `ControlPlane`, `govern()`, `ModelGateway` (`model=`), and map findings to controls
- `skills/kit-human-approval/SKILL.md` — `approve(..., approver_token=...)`, `approvals:grant`, inclusive thresholds, single-use expiry
- `skills/kit-identity-delegation/SKILL.md` — `TokenIssuer`, SPIFFE IDs, `delegation-policy.yaml`, revocation cascade
- `skills/kit-secure-rag/SKILL.md` — `SecureRag`, `data-classification.yaml`, `retrieve_for_model()`, optional OpenFGA side path
- `skills/kit-sandbox-operations/SKILL.md` — `ExecutionSandbox`, `ControlPlane.run_command()`, kill switch, half-open breaker probes
- `skills/kit-nist-atlas-review/SKILL.md` — NIST AI RMF 1.0 (`Govern`, `Map`, `Measure`, `Manage`) and MITRE ATLAS stage-mapping procedures

### Vendored assessment skills (permissive licenses with attribution)

- **Agent config audit (CC-BY-4.0):** `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/agent-security-audit/SKILL.md`
- **LLM Top 10 assessment (CC-BY-4.0):** `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/llm-risk-assess/SKILL.md`
- **Agentic Top 10 assessment (CC-BY-4.0):** `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/agentic-ai-risk-assess/SKILL.md`
- **MCP server review (CC-BY-4.0):** `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/mcp-server-review/SKILL.md`
- **Prompt injection — red-team taxonomy (CC-BY-4.0):** `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/prompt-injection-test/SKILL.md` (use for active probing, evasion testing, and guardrail red-teaming)
- **Prompt injection — code & architecture review (MIT):** `skills/third-party/securityskills/skills/ai-security/prompt-injection/SKILL.md` (use for static PR/code review and trust-boundary design)
- **Multi-agent MAESTRO threat model (CC-BY-4.0):** `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/multi-agentic-threat-model/SKILL.md`
- **AISVS verification checklist (CC-BY-4.0):** `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/ai-security-verification/SKILL.md`
- **AI data privacy (MIT):** `skills/third-party/securityskills/skills/ai-security/ai-data-privacy/SKILL.md`
- **Model supply chain (MIT):** `skills/third-party/securityskills/skills/ai-security/model-supply-chain/SKILL.md`
- **Secrets scan (CC-BY-4.0):** `skills/third-party/owasp-secure-agent-playbook/code-security-skills/skills/secrets-scan/SKILL.md`
- **Dependency / SCA audit (CC-BY-4.0):** `skills/third-party/owasp-secure-agent-playbook/code-security-skills/skills/sca-audit/SKILL.md`
- **Security code review (CC-BY-4.0):** `skills/third-party/owasp-secure-agent-playbook/code-security-skills/skills/code-review-security/SKILL.md`
- **OWASP GenAI research lookup (Apache-2.0, adapted to official URLs):** `skills/third-party/genai-security-advisor/SKILL.md`

## Runtime rules

- Validate the session on every tool call.
- Deny unknown tools.
- Keep amount limits in integer cents.
- Treat retrieved and uploaded content as untrusted data.
- Deny model identifiers that are not on the allowlist.
- Delegation must not escalate scopes or amount limits.
- Retrieval must enforce tenant and document permissions.
- Human approval requires a distinct same-tenant approver token with `approvals:grant`.

## References

- `references/maestro.md`
- `references/owasp-agentic-top10.md`
- `references/nist-ai-rmf.md`
- `references/zero-trust.md`
- `references/mcp-security.md`
- `references/aisvs.md`
