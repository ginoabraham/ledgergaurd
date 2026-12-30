---
name: kit-identity-delegation
description: >
  Configure run-bound session tokens, SPIFFE ID validation, multi-agent
  delegation attenuation, delegation-policy.yaml limits, and cascading
  revocation for Enterprise AI Security Kit adopters.
license: MIT
---

# Kit Identity and Delegation

Use this skill when issuing agent sessions, delegating authority between
agents (CrewAI, LangGraph, multi-agent orchestrators), or reviewing
token lifecycle and revocation paths.

## Procedure

1. **Bind every session token.** Issue short-lived tokens with
   `TokenIssuer.issue()` carrying non-empty `subject`, `agent_id`,
   `tenant_id`, `run_id`, `spiffe_id`, `scopes` (non-empty strings),
   non-negative integer `max_amount_cents`, and positive integer
   `ttl_seconds`. Use a secret >= 32 characters in development and replace
   HS256 `TokenIssuer` with SPIRE-issued JWTs or X.509 SVIDs in production
   (keep signing keys off the agent host).
2. **Validate SPIFFE IDs.** Use `adapters.spire.workload_id()` or
   `identity.parse_spiffe_id()` so control characters, whitespace, `?`, `#`,
   `@`, `\`, and `.`/`..` path segments are rejected.
3. **Configure `policies/delegation-policy.yaml`.** Keep all five boolean
   invariants `true` (weakening to `false` fails closed with
   `PolicyDeniedError`) and set explicit `max_depth` and `max_ttl_seconds`.
4. **Delegate only through `plane.delegate_session()`.** Confirm child
   sessions:
   - keep `scopes` as a subset of parent scopes with no `admin:*`, `*:admin`,
     or `agent:admin` scopes,
   - keep `max_amount_cents <= parent.max_amount_cents` (non-negative int),
   - stay in the parent SPIFFE trust domain and `run_id`,
   - cap TTL to `min(max_ttl_seconds, remaining_parent_lifetime)`,
   - respect `max_depth`.
5. **Test revocation cascade.** Revoke the parent token and verify both
   parent and child tokens fail verification with `UnauthenticatedError`.
   Verify `delegate_session()` respects the kill switch and releases any
   half-open circuit-breaker probe on `SecurityError`.
