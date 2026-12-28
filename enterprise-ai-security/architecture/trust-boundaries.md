# Trust boundaries

1. **Human or upstream service to agent.** The agent receives a
   short-lived session. The agent does not mint its own authority.
2. **Agent to model.** Untrusted documents enter only inside
   `<untrusted_document>` tags. Claude identifiers are denied.
3. **Agent to tool.** Every call crosses the tool gateway. Direct tool
   handles are not given to the agent.
4. **Agent to data.** Retrieval checks tenant, reader, and
   classification.
5. **Agent to agent.** Delegation cannot add scopes or raise limits.
6. **Control plane to audit store.** Decisions are hash-chained.
7. **Kit to upstream frameworks.** Optional adapters fail closed if
   the upstream service is missing or returns no decision.
