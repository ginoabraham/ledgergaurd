# Identity

The default local runtime uses HS256 `TokenIssuer` in
`src/enterprise_ai_security/identity.py`.

SPIRE is an optional external integration—it is not on the default
execution path. Production deployments should replace `TokenIssuer`
with SPIRE-issued JWTs or X.509 SVIDs; see
`src/enterprise_ai_security/adapters/spire.py` for SPIFFE ID helpers.

Every token carries subject, agent, tenant, scopes, integer amount
limit, SPIFFE ID, run ID, expiry, and delegation depth.
