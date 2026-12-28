# Production readiness

Do not treat the local runtime as production-ready until these are true:

- Session signing keys are outside the agent process.
- Workload identity is issued by SPIRE or an equivalent control plane.
- Policy is default deny and reviewed.
- Administrative tools are unreachable from agent sessions.
- RAG authorization is enforced at retrieval time and at the source system.
- Model identifiers are allowlisted. Claude remains denied under this license.
- Audit events are stored off the agent host.
- Security tests and the release gate run in CI.
- Upstream packages are pinned and reviewed for license, advisories, and data handling.
- A human approval path exists for high-impact actions.
