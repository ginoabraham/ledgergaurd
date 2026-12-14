# Runbook 02: LLM outage and circuit breaker

## Symptoms

- `LLMProviderCircuitOpen` alert fires (`ledgerguard_llm_circuit_open == 1`).
- Exception invoices move to `AWAITING_APPROVAL` with reason `LLM circuit is open` or
  `LLM transient failure`.
- Logs show `circuit_opened` after five consecutive 429 or 5xx responses.

## Behaviour during an outage

- Clean 3-way matches continue on the deterministic fast path, which makes no LLM calls.
- Exception invoices are checkpointed for human review instead of failing, so queue messages are
  acknowledged and nothing is lost.
- After a 30-second cooldown the breaker becomes half-open and probes with the next call. One success
  closes the circuit; one failure re-opens it.

## Actions

1. Check the provider status page and the error rate in logs (`LLMTransientError`).
2. If the outage is prolonged, staff the approval queue; reviewers can resolve escalated runs manually.
3. Optionally set `FEATURE_AUTO_POST_ENABLED=false` to route every invoice through human review while
   the provider is unstable.
4. If a different model endpoint is healthy, switch `LLM_MODEL` and restart the worker.

## Recovery

- Confirm `ledgerguard_llm_circuit_open` returns to 0.
- Re-process escalated runs from the approval queue, or re-submit the invoices with
  `POST /invoices/<invoice_id>/process`.
- Check vendor spend with `GET /finops/vendor-spend` to confirm the outage did not burn budget on
  retries.
