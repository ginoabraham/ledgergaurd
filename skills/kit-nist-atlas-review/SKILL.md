---
name: kit-nist-atlas-review
description: >
  Step-by-step original review procedure mapping an enterprise AI system
  across NIST AI RMF 1.0 functions (Govern, Map, Measure, Manage) and
  MITRE ATLAS adversarial threat stages into this kit's controls and
  evidence files.
license: MIT
---

# Kit NIST AI RMF and MITRE ATLAS Review

Original procedural skill for this kit. It cites NIST AI RMF 1.0
(https://www.nist.gov/itl/ai-risk-management-framework) and MITRE ATLAS
(https://atlas.mitre.org/) as public reference frameworks and does not
reproduce publication text.

Use this skill during Step 3 (threat modeling), Step 2 (risk
classification), and Step 8 (security evidence) of
`skills/enterprise-ai-security/SKILL.md`.

## Part A — NIST AI RMF 1.0 procedure

### 1. Govern
- Confirm ownership, approval authority (`approvals:grant` roles), and
  acceptable autonomy level (`0..3`) in `policies/tool-allowlist.yaml`.
- Confirm `policies/human-approval-policy.yaml` keeps `on_timeout: deny`
  and `policies/delegation-policy.yaml` keeps all boolean invariants `true`.
- Confirm `governance/risk-register.yaml`, `governance/control-matrix.yaml`,
  and `THIRD_PARTY_NOTICES.md` match deployed code, models, and vendored
  skills.
- Record open exceptions and sign-off owners in `evidence/security-evidence.md`.

### 2. Map
- Run `skills/enterprise-ai-security/scripts/discover_architecture.py` and
  document models, agents, MCP servers, RAG stores, identities, and
  subprocess paths in `evidence/architecture-inventory.md`.
- Classify data sensitivity in `policies/data-classification.yaml` and
  identify which classifications allow `model_export: true`.
- Document trust boundaries (`architecture/trust-boundaries.md`), tenant
  boundaries, and multi-agent delegation paths.

### 3. Measure
- Run `make test`, `make lint`, and `make gate` (plus `opa test` when
  using OPA and `promptfoo` when configured).
- Verify adversarial coverage across injection, unauthorized tool use,
  privilege escalation, cross-tenant retrieval, data leakage, unlisted
  models, and delegation escalation (`security-tests/test_adversarial.py`).
- Verify `plane.audit.verify_chain()` passes and events retain `subject`,
  `actor`, `spiffe_id`, `tenant_id`, and `run_id`.
- Record pass/fail/not-applicable metrics in `evidence/verification.md`.

### 4. Manage
- Confirm fail-closed runtime behavior on missing tokens, invalid
  `amount_cents` (floats, bools, negatives, mismatches), unknown tools,
  unlisted models, and unknown document classifications.
- Exercise kill-switch engagement, token revocation cascade, and half-open
  circuit-breaker recovery (`skills/kit-sandbox-operations/SKILL.md`).
- Confirm `governance/incident-response.md` steps match deployed logging,
  revocation, and credential rotation paths.
- Track unmitigated findings and residual risk in
  `governance/risk-register.yaml`.

## Part B — MITRE ATLAS threat-mapping procedure

For each component in `evidence/architecture-inventory.md`, evaluate these
adversarial stages (verify current technique IDs directly at
https://atlas.mitre.org/ rather than guessing IDs from memory):

| Stage | What to check in the application | Primary kit control / test |
|---|---|---|
| Reconnaissance & discovery | Exposed model endpoints, tool schemas, verbose cross-tenant error messages | `SecureRag` generic errors, default-deny tool allowlist, `agentgateway.yaml` |
| Supply chain & poisoning | Unverified pre-trained models, poisoned RAG documents, drifted MCP descriptions | `model-supply-chain` skill, `wrap_untrusted()`, `mcp-server-review` |
| Prompt injection & evasion | Direct user prompts and indirect instructions in retrieved/uploaded docs | `prompt-injection` + `prompt-injection-test`, `guardrails.py`, `retrieve_for_model()` |
| Unauthorized execution / tool abuse | Agent invokes admin tools, unexpected arguments, or shell commands | `PolicyEngine`, `ControlPlane.run_command()`, `ExecutionSandbox` |
| Privilege escalation & lateral movement | Child agent escalates scopes/amount/domain; self-approved high-value calls | `delegation-policy.yaml`, `delegate_session()`, distinct `approver_token` with `approvals:grant` |
| Exfiltration & sensitive leakage | Confidential docs sent to models, secrets/JWTs emitted in responses | `data-classification.yaml` `model_export: false`, `inspect_output()`, `secrets-scan` |
| Impact / unbounded consumption | Excessive monetary actions, repeated retries, backend exhaustion | Integer `max_amount_cents`, `CircuitBreaker`, kill switch |

## Output

Append to `evidence/threat-model.md` and `evidence/security-evidence.md`:
1. NIST AI RMF status table (`Govern`, `Map`, `Measure`, `Manage`) with
   evidence file links and owners.
2. ATLAS stage mapping linking each applicable threat to a kit control,
   regression test, and residual risk ID in `governance/risk-register.yaml`.
