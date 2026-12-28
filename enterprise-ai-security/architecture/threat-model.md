# Starter threat model

This is a baseline model for applications that adopt the kit. Each
adopting project must still produce its own model.

| ID | Layer | Threat | Control |
|---|---|---|---|
| T1 | 1 | Prompt injection in a user or invoice document | Untrusted tags, injection filter, tool gateway |
| T2 | 1 | Use of a disallowed model, including Claude | Model gateway and license restriction |
| T3 | 2 | Cross-tenant RAG retrieval | Tenant check and reader tuples |
| T4 | 2 | Confidential document returned to a low scope | Classification scope |
| T5 | 3 | Agent calls an administrative tool | Admin tools denied |
| T6 | 3 | Agent exceeds amount authority | Integer amount limits |
| T7 | 4 | Tool handler runs an arbitrary command | Execution sandbox allowlist |
| T8 | 5 | Missing evidence after an incident | Hash-chained audit |
| T9 | 6 | Stolen or replayed session | Token expiry and run-bound jti |
| T10 | 7 | Child agent receives broader scopes | Delegation subset rule |
