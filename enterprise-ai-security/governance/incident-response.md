# Incident response

1. Engage the kill switch. New tool, model, and retrieval calls fail closed.
2. Revoke active session tokens.
3. Preserve the audit chain and verify `AuditLog.verify_chain()`.
4. Identify the agent SPIFFE ID, tenant, run, and denied or allowed actions.
5. Rotate credentials that the agent could reach.
6. Record residual risk and whether a policy or allowlist change is required.
7. Re-enable traffic only after the release gate passes.
