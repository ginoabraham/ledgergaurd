# AISVS-oriented verification

OWASP AISVS is licensed CC-BY-SA-4.0. This checklist is original kit
text. It cites AISVS as the verification standard and does not copy
AISVS requirement wording.

For each item record pass, fail, or not applicable, plus evidence.

1. Model providers and model IDs are inventoried.
2. Claude and Anthropic identifiers are denied by this kit's license and gateway.
3. Prompts separate trusted instructions from untrusted documents.
4. Tool calls are authenticated and authorized outside the model.
5. Administrative actions are unavailable to agent sessions.
6. Retrieval enforces tenant and document permissions.
7. Secrets are blocked from model output.
8. High-impact actions require human approval.
9. Delegation cannot escalate privilege.
10. Security tests run in CI and block release on failure.
11. Audit events form a verifiable hash chain.
12. Residual risks are recorded in the risk register.
