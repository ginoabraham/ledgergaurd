# Reference architecture

This kit is a security layer around existing agent frameworks. It is
not a new agent framework.

```mermaid
flowchart LR
    User --> Agent
    Agent --> ModelGW["Model gateway"]
    Agent --> ToolGW["Tool gateway"]
    Agent --> RAG["Secure RAG"]
    ModelGW --> Guardrails
    ToolGW --> Policy["Default-deny policy"]
    Policy --> Identity
    ToolGW --> Tools
    RAG --> Authz["Tenant and document authorization"]
    Policy --> Audit
    ToolGW --> Audit
    ModelGW --> Audit
```

LedgerGuard is the original reference application. Its FastMCP gateway
already enforces session JWTs, scopes, amount limits, and fail-closed
denials. This kit extracts that pattern so other frameworks can use it.

Optional enterprise attachments:

- Microsoft Agent Governance Toolkit for framework-specific hosting
- Open Policy Agent for externalized policy decisions
- OpenFGA for relationship-based RAG authorization
- SPIRE for workload identity
- Agentgateway for LLM and MCP traffic
- NeMo Guardrails for additional model rails
- Promptfoo for continuous adversarial evaluation
