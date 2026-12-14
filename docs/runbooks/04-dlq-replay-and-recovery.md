# Runbook 04: DLQ replay and recovery

## Symptoms

- `DLQDepthNonZero` alert: messages have been in `ledgerguard-dlq` for more than a minute.
- `ledgerguard_dlq_messages_total` increases.

## How messages reach the DLQ

The worker retries a failed message up to three times (`MAX_RECEIVE_ATTEMPTS`). After the third
failure, or immediately for messages flagged `poison`, the message is moved to the DLQ with the error
reason, source queue, and original `dedup_id` in its attributes.

## Diagnosis

```bash
python scripts/replay_dlq.py --list
python scripts/replay_dlq.py --list --error-type RuntimeError
```

Group failures by error type. Common causes: missing invoice objects (`INVOICE_NOT_FOUND` or storage
errors), malformed payloads, and ledger unavailability.

## Recovery

1. Fix the underlying cause (restore the object, fix the payload, restore TigerBeetle).
2. Dry run: `python scripts/replay_dlq.py --replay --dry-run`.
3. Redrive: `python scripts/replay_dlq.py --replay --error-type <Type> --limit 50`. Messages are
   republished to `ledgerguard-jobs` with their original `dedup_id`, so deterministic transfer ids and
   the processed-message table prevent duplicate postings.
4. Confirm the DLQ is empty and `make reconcile-totals` reports zero variance.

## Poison pills

Messages that fail again after replay should be inspected, corrected, and re-uploaded through
`POST /invoices`. Do not redrive a message that fails validation.
