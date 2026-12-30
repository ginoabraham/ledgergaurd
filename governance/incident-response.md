# Incident Response — LedgerGuard AI Security

See also `docs/runbooks/03-prompt-injection-incident.md` and `docs/runbooks/02-llm-outage-circuit-breaker.md`.

## 1. Immediate Containment (< 5 minutes)
1. **Engage the emergency kill switch:**
   - Set `kill_switch: true` in `policies/tool-allowlist.yaml` (or call `engine.control_plane.engage_kill_switch()`), AND set `FEATURE_AUTO_POST_ENABLED=false` (forces all invoices to human review).
   - Confirm `ControlPlane` blocks `invoke_tool`, `complete`, `retrieve`, `retrieve_for_model`, `delegate_session`, `approve`, and `run_command` with `KillSwitchError`.
2. **Revoke compromised sessions:**
   - Call `engine.issuer.revoke(jti)` (and `engine.control_plane.issuer.revoke(jti)`). Confirm cascading revocation invalidates all child delegated tokens in both memory and SQLite `session_tokens`.
3. **Halt automated ledger posting if financial integrity is in question:**
   - Set `store.set_state("posting_halted", "true")` and run `make reconcile-totals` to compare posted projections against TigerBeetle balances.

## 2. Forensics & Audit Integrity Verification
1. **Verify hash-chained audit logs:**
   - Call `GET /security/audit/verify` or verify `store.verify_audit_chain()` AND `engine.control_plane.audit.verify_chain()`.
   - Inspect `GET /security/events` and `GET /runs/{run_id}/trace` to trace `subject`, `actor`, `spiffe_id`, `tenant_id`, `run_id`, `tool_name`, `decision`, and `trace_id`.
2. **Preserve immutable evidence:**
   - Retrieve encrypted WORM audit bundles (`audit/{run_id}.json.enc`) from the audit object store and preserve raw invoice objects.

## 3. Eradication & Credential Rotation
1. Rotate `JWT_SIGNING_KEY_SECRET` (Ed25519 private key) and `AUDIT_ENCRYPTION_KEY_SECRET` in AWS Secrets Manager / Azure Key Vault / GCP Secret Manager.
2. Rotate `ANTHROPIC_API_KEY` if model prompt/output leakage occurred.
3. Add a regression test in `security-tests/test_adversarial.py` reproducing the attack vector.
4. Update `governance/risk-register.yaml` and `evidence/security-evidence.md` with root cause and remediation.

## 4. Recovery & Re-enablement
1. Run `make test`, `make check-security`, `make gate`, and `make reconcile-totals`.
2. Validate clean staging runs in `EXECUTION_MODE=shadow` before restoring `kill_switch: false` and `FEATURE_AUTO_POST_ENABLED=true`.
