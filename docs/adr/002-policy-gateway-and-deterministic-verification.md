# ADR 002: Policy gateway and deterministic verification

## Status

Accepted.

## Context

An LLM agent that can post journal entries is a financial risk. Prompt injection inside invoice text
can try to redirect payments or approve amounts beyond delegated authority.

## Decision

- The agent holds an EdDSA session JWT with scopes `ledger:read`, `policy:read`, `ledger:draft`, and
  `ledger:write_limited`, plus `max_usd_limit` (50000 cents). The gateway verifies with the public key
  and requires the token's `jti` to be recorded for the same run.
- Every tool call passes through the FastMCP gateway, which verifies the signature, expiry, and `jti`,
  checks the scope required by the tool, and audits the decision. Administrative tools (`vendor:admin`)
  are denied with `403 SCOPE_VIOLATION`. In-process calls pass the token as a tool argument. Network
  calls pass it in MCP request metadata (`_meta.session_token`).
- Drafts are checked by an independent verifier: integer cents, balanced debits and credits, valid
  accounts, amount equal to the routed variance, and provenance citing the purchase order and invoice.
- Posting amounts at or above the delegated limit create two-phase pending transfers and checkpoint the
  run as `AWAITING_APPROVAL`. Amounts above the human review ceiling (1000000 cents) are denied with
  `403 AMOUNT_EXCEEDS_LIMIT`.
- Invoice text is passed to the model only inside `<untrusted_invoice_document>` tags.

## Consequences

- The gateway is on the critical path of every write, which adds a small latency cost and centralises
  audit evidence.
- A compromised model can still attempt prohibited calls; the gateway guarantees those attempts never
  reach the ledger and leaves an audit trail.
