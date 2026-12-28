# MAESTRO layers

Original summary for this kit. CSA MAESTRO was created by Ken Huang
and published by the Cloud Security Alliance. This file does not copy
the CSA paper or the CC-BY-SA MAESTRO playbook.

| Layer | Name | What to inventory | Typical controls in this kit |
|---|---|---|---|
| 1 | Foundation models | Model IDs, providers, hosting | Model gateway, guardrails, denied Claude identifiers |
| 2 | Data operations | Stores, RAG indexes, classifications | Secure RAG, tenant isolation, classification policy |
| 3 | Agent frameworks | Planners, tool loops, memory | `govern()` wrapper, default-deny tool policy |
| 4 | Deployment infrastructure | Runtime, sandbox, cluster | Execution sandbox, kill switch, circuit breaker |
| 5 | Evaluation and observability | Tests, traces, audit | Hash-chained audit, security tests, release gate |
| 6 | Security and compliance | Identity, policy, evidence | Session tokens, SPIFFE IDs, OPA policy, control matrix |
| 7 | Agent ecosystem | MCP, A2A, gateways, plugins | Tool gateway, Agentgateway template, delegation policy |

For each layer, record traditional threats and threats that grow
because of autonomy, non-determinism, or missing trust boundaries.
