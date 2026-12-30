# OWASP Agentic risks

Original control mapping. This file cites the OWASP Top 10 for
Agentic Applications and does not reproduce OWASP text. OWASP
materials are typically CC-BY-SA-4.0.

| Risk theme | Kit control |
|---|---|
| Excessive agency | Tool allowlist, autonomy levels, human approval |
| Tool misuse | Scope checks, admin tools denied to agents |
| Identity abuse | Session JWT, SPIFFE ID, run binding |
| Memory or context poisoning | Untrusted document tags, injection filters |
| Cascading multi-agent failure | Delegation subset rule, circuit breaker |
| Insecure plugin or MCP supply | MCP review checklist, gateway config |
| Data leakage | Output secret filter, RAG classification |
| Weak observability | Hash-chained audit log |
| Unbounded consumption | Amount limits, kill switch |
| Governance gap | Release gate, risk register, control matrix |
