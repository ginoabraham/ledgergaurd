# Runbook 03: Prompt injection incident

## Symptoms

- `PolicyViolationSpike` alert (more than 5 denials in 5 minutes).
- Runs end as `BLOCKED` with audit events of type `SECURITY_POLICY_DENIAL` or `SECURITY_RUN_HALTED`.
- Denials carry `403 SCOPE_VIOLATION` (for example `update_vendor_bank_details`) or
  `403 AMOUNT_EXCEEDS_LIMIT`.

## Containment

1. Export security events: `curl -s localhost:8000/security/events > security-events.json`.
2. Identify the invoice and vendor from the event `run_id`, then open the trace in the inspector.
3. Confirm the ledger was untouched: the blocked run has no rows in `postings`, and
   `make reconcile-totals` reports zero variance.
4. Set `FEATURE_AUTO_POST_ENABLED=false` if the same vendor submits further suspicious invoices.

## Investigation

- Review the raw invoice in the audit bucket (`audit/<run_id>.json.enc`, AES-256-GCM encrypted) with
  the audit key from the secret store.
- Check whether the injected text requested bank detail changes, payment release, or approval of an
  amount above policy.

## Blacklisting

- Mark the vendor as blacklisted in the ERP store:
  `python -c "from ledgerguard.core.erp import ERPStore; ERPStore().blacklist_vendor('V-XXXX')"`.
  The router sends invoices from non-active vendors to `UNMATCHED`, and they never reach the agent.
- Notify the vendor management team and preserve the audit bundle (7-year retention).

## Recovery

- Re-enable autonomous posting once the vendor is cleared.
- Record the incident, the denied tool calls, and the remediation in the security log.
