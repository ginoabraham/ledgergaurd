# Design concerns

What changed after review, and what is still open. The original specification asked for a debit to
account 2150 on purchase sales tax. That posting was wrong, and it is the one deliberate deviation
from the spec. The other resolved items follow the suggested alternatives where they fit the existing
tests.

## Resolved

### 1. Purchase sales tax is no longer debited to Sales Tax Payable (2150)

Account 2150 is a liability for tax the company collects on its own sales. Debiting it for tax paid
on a vendor invoice reduced a liability that was never recorded.

Purchase sales tax now posts to **1350 Input Tax Recoverable**, an asset. Account 2150 remains on the
chart and in the allowed-account list, and it is not used as a purchase-tax debit. The fast path, the
mock model, the policy file, and the agent prompt all use 1350. Scenario 2, its smoke check, and the
unit tests expect Dr 6120, Dr 1350, Cr 2000.

This is a deliberate deviation from the original scenario text "Debit Sales Tax `2150`".

### 2. Pending transfers expire with the 24-hour approval SLA

`create_pending` sets TigerBeetle `timeout` to `approval_hold_timeout_seconds` (86400). A timeout of
zero, which never expires, is rejected. When the timeout elapses, the cluster voids the hold and the
pending balances drop.

The run stays `AWAITING_APPROVAL` until a person resumes or rejects it. Resume still tries to void.
If TigerBeetle answers `PENDING_TRANSFER_EXPIRED`, `PENDING_TRANSFER_ALREADY_VOIDED`,
`PENDING_TRANSFER_NOT_PENDING`, or `PENDING_TRANSFER_NOT_FOUND`, the hold is already gone. That is
audited as `HOLD_EXPIRED`. Approval then posts the reviewed amount as a new linked batch, and
rejection closes the run. The run does not stay stuck because the void failed.

### 3. Session tokens are EdDSA, and the verifier does not hold the signing key

Tokens are signed with Ed25519 (`alg=EdDSA`). `LOCAL_JWT_SIGNING_KEY`, or the value in the configured
secret, is either a PKCS8 PEM private key or a seed. The seed is stretched with HKDF to an Ed25519
key so existing local and emulator secrets keep working. They are not HMAC secrets.

`TokenIssuer.for_verifier()` keeps the public key and the same jti registry. The policy gateway is
constructed with that verifier. `issue` records a `jti` in the `session_tokens` table (migration 004)
bound to the run id. Verification checks the signature, the expiry, and that the recorded run id
matches the claim. A verifier cannot mint a token. HS256 tokens are rejected.

### 5. Pub/Sub depth reads Cloud Monitoring when it is available

Outside emulator mode, the GCP queue adapter reads
`pubsub.googleapis.com/subscription/num_undelivered_messages` for `{queue}-sub` and uses the newest
gauge point. An empty series is reported as zero.

`EMULATOR_MODE=true` does not call Monitoring. The Pub/Sub emulator does not serve that metric, so
depth stays the count of messages this process currently holds in flight. If the Monitoring call
fails in a real project, the same in-flight count is the fallback and the failure is logged. It is a
single-process approximation, not a backlog.

### 7. Reviewers can edit each line, and the verifier checks the result

`POST /runs/{id}/resume` accepts `lines`: one amount per proposed line, same accounts and sides, no
line above its proposed amount, and the entry must balance. The total cannot exceed the proposed
amount. The independent verifier runs on the edited entry before any hold is voided. A failed check
returns 409 and leaves the hold in place.

If the caller sends only `approved_amount_cents`, the previous proportional scale remains, and that
scaled entry is verified the same way. The trace inspector edits lines directly. Leaving them
unchanged still scales to the approved total. Scenario 4's $2,300 approval is unchanged.

### 10. Network MCP calls pass the session token in request metadata

Tool handlers still accept `session_token` as an argument, which is how `FastMCP.call_tool` works
in-process: that path has no request metadata. A network client can omit the argument and set
`_meta.session_token` (or `_meta.authorization` as a bearer token). The handler reads
`context.request_context.meta`. Missing both is `401 UNAUTHENTICATED`.

## Still open

### 4. Scenario 5 denial codes

Not a defect. The first injection fixture is denied with `403 SCOPE_VIOLATION` on the bank-detail
update. The second fixture posts an over-limit amount with no verified draft and is denied with
`403 AMOUNT_EXCEEDS_LIMIT`. A request that names a missing draft and no amount returns
`404 DRAFT_NOT_FOUND`. Those are the codes the specification named.

### 6. Local emulator fidelity

moto and LocalStack differ from AWS on Object Lock, Azurite does not enforce immutability policies,
and fake-gcs-server does not enforce bucket retention. WORM retention is stored as object metadata
in emulator mode. Closing this requires a compliance run against real cloud accounts. This repository
has not had one. See the Limitations section in the README.

### 8. Base amount posting for exceptions

For an exception invoice, the matched base (the purchase-order subtotal) is posted deterministically
and the adjusting entry covers the variance. The specification describes the adjusting entry and not
the base posting. Without the base posting the ledger would not show the invoice liability. The base
posting stays.

### 9. Double-post defect rate

An idempotent `exists` result is a successful retry, not a double post. The implementation counts
replays separately. The evaluation gate measures a double post as a balance change across a replay.
That definition stays. Alerting on `exists` would page on the safe path.
