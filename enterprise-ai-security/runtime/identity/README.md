# Identity

Local development uses `TokenIssuer` in
`src/enterprise_ai_security/identity.py`.

Production should issue SPIFFE IDs with SPIRE. See
`src/enterprise_ai_security/adapters/spire.py`.

Every token carries subject, agent, tenant, scopes, integer amount
limit, SPIFFE ID, and run ID.
