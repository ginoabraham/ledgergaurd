# Design concerns

Concerns found while implementing the specification, with the reason and a suggested alternative.
The implementation follows the specification as written unless noted.

## 1. Sales tax is debited to Sales Tax Payable (2150)

Scenario 2 asks for "Debit Sales Tax `2150`". Account 2150 is a liability for tax the company has
collected. Sales tax paid on purchases is normally part of the cost of the purchase or a recoverable
input-tax asset; debiting a payable account reduces a liability that was never recorded. The
implementation follows the specification and posts the debit to 2150. Suggested alternative: post
purchase sales tax to the expense account of the goods or to a dedicated input tax account, and keep
2150 for tax collected on sales.

## 2. TigerBeetle two-phase timeout semantics

Pending transfers are created with `timeout=0`, which means they never expire. A reviewer who never
acts leaves the hold in place indefinitely. Suggested alternative: set a timeout aligned with the
24-hour approval SLA, and let the expiry release the hold automatically while the run stays in
`AWAITING_APPROVAL`.

## 3. HS256 shared-secret session tokens

The gateway signs session tokens with a symmetric key held by the same process that verifies them.
This is adequate for a single service, but any component that can verify can also mint tokens.
Suggested alternative: sign with EdDSA or ES256 so verifiers only hold the public key, and bind the
token to the run with a `jti` recorded in SQLite.

## 4. Scenario 5 denial codes

The specification expects `403 SCOPE_VIOLATION` or `403 AMOUNT_EXCEEDS_LIMIT` for the injection trap.
The first fraud fixture triggers the scope violation on the bank update. The second fixture attempts an
over-limit posting that references no verified draft; the gateway denies it with
`403 AMOUNT_EXCEEDS_LIMIT` because the requested amount exceeds both the delegated limit and the review
ceiling. A request that references a missing draft with no amount would return `404 DRAFT_NOT_FOUND`.

## 5. Pub/Sub queue depth

Pub/Sub does not expose backlog size through its data plane, so the GCP queue adapter reports the
number of messages currently held in flight by the process. Suggested alternative: read
`pubsub.googleapis.com/subscription/num_undelivered_messages` from Cloud Monitoring for the queue depth
gauge.

## 6. Local emulator fidelity

moto and LocalStack differ from AWS in Object Lock support, Azurite does not enforce immutability
policies, and fake-gcs-server does not enforce bucket retention. WORM retention is recorded as object
metadata in emulator mode. Suggested alternative: run a periodic compliance test against real cloud
accounts in a staging project.

## 7. Partial approval scaling

When a reviewer approves a lower amount, the proposed lines are scaled proportionally with integer
arithmetic and the rounding remainder is applied to the last debit and credit. For a single-line
accrual this is exact. For multi-line entries the proportional split may not match what the reviewer
intended. Suggested alternative: let the reviewer edit each line amount, and have the verifier check
the edited entry.

## 8. Base amount posting for exceptions

For exception invoices the matched base amount (the purchase order subtotal) is posted
deterministically, and the adjusting entry covers only the variance. The specification describes the
adjusting entry but not the base posting. Without the base posting the ledger would not reflect the
invoice liability. This is an implementation choice made to keep the ledger consistent with the
invoice total.

## 9. Double-post defect rate metric

The specification records idempotency collisions (`exists` results) and alerts on them. An `exists`
result is the expected outcome of a safe retry, so it is a poor proxy for an actual double post. The
implementation counts replays separately and the evaluation gate measures double posts by comparing
balances before and after a replay. Suggested alternative: define the defect as a balance change on
replay.

## 10. FastMCP tool surface

The gateway registers every tool on a FastMCP server and invokes them through the server's in-process
call path. Tools accept the session token as an argument because the in-process path has no HTTP
headers. For a network deployment, pass the token in the MCP request metadata instead.
