# Runbook 01: Stuck pending transfers

## Symptoms

- Runs remain in `AWAITING_APPROVAL` for more than 24 hours (`ApprovalQueueSLABreach`).
- Account balances show non-zero `debits_pending` or `credits_pending` on accounts 6200 or 2200.
  After the 24-hour hold timeout those pending balances return to zero on their own. The run stays
  `AWAITING_APPROVAL` until a reviewer resumes or rejects it.
- `ledgerguard_pending_approvals_gauge` stays above zero after reviewers have acted.

## Diagnosis

1. List pending runs: `curl -s localhost:8000/approvals | jq '.runs[] | {run_id, invoice_id, updated_at}'`.
2. Inspect the trace: `curl -s localhost:8000/runs/<run_id>/trace | jq '.checkpoints[-1]'` and confirm
   `pending_tb_transfer_ids` is populated.
3. Check the hold in the ledger with the balances endpoint: `curl -s localhost:8000/ledger/balances`.
4. Confirm TigerBeetle is reachable: `curl -s localhost:8000/readyz`.

## Resolution

- If the invoice is legitimate, have the reviewer approve or adjust it in the Trace Inspector
  (`Resume`) or via `POST /runs/<run_id>/resume` with `approved_amount_cents`. To set each line rather
  than a proportional split, send `lines` with the edited debit and credit amounts. The verifier checks
  that entry before anything is posted. The worker voids an open pending transfer
  (`VOID_PENDING_TRANSFER`) and posts the approved amount.
- If the 24-hour timeout has already released the hold, resume still posts the approved amount, or
  reject still closes the run. TigerBeetle reports `PENDING_TRANSFER_EXPIRED` (or an already-voided
  hold). That is recorded as `HOLD_EXPIRED` and is not a failed resume.
- If the invoice should not be paid, reject it (`decision: "reject"`), which voids an open hold.
- If a resume failed midway, re-run the same resume. Transfer ids are deterministic, so a repeated
  void or post returns `exists` and does not double-post.
- If TigerBeetle was unreachable, restore it, then repeat the resume.

## Verification

- The run status is `POSTED` or `REJECTED`.
- Pending balances for the held amount return to their previous values.
- `make reconcile-totals` reports `variance_cents: 0`.
