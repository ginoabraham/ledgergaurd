---
name: kit-human-approval
description: >
  Design, implement, and verify distinct-approver human-in-the-loop gates
  using ControlPlane.approve(), ApprovalRequiredError, approvals:grant scope,
  inclusive thresholds, and human-approval-policy.yaml.
license: MIT
---

# Kit Human Approval

Use this skill when an application exposes state-changing, financial, or
high-impact actions governed by autonomy levels `1` or `2`.

## Procedure

1. **Choose the autonomy level** in `policies/tool-allowlist.yaml`
   (`0..3`; higher values fail closed):
   - `0`: deny all tool execution.
   - `1`: require human approval on every amount-bearing tool call.
   - `2`: require human approval when `amount_cents >= threshold`
     (inclusive), taking the strictest of the tool's
     `require_approval_above_cents` and `human-approval-policy.yaml`.
   - `3`: run non-admin tools without approval holds (`admin: true` tools
     stay denied to agent sessions).
2. **Enforce policy rules.** Keep `human-approval-policy.yaml` configured
   with `on_timeout: deny`, positive `timeout_seconds`, and
   `amount_cents_at_or_above`. Verify `require_approval_above_cents <=
   max_amount_cents` on every tool.
3. **Require a distinct approver principal.** When `invoke_tool()` raises
   `ApprovalRequiredError` (or `authorize_tool()` returns `disposition="ask"`),
   call:
   `plane.approve(approval_id, token=agent_token, approver_token=human_token, call=call)`
   Confirm `approver_token`:
   - belongs to the same `tenant_id`,
   - has a distinct `subject` and `agent_id` (self-approval raises
     `PolicyDeniedError`),
   - holds the `approvals:grant` scope (otherwise `ScopeViolationError`).
4. **Verify single-use binding and audit.** Confirm:
   - approval IDs cannot be overwritten once created,
   - dry-run `authorize_tool()` and low-value calls do not consume approvals,
   - approvals expire at `expires_at <= issuer.now()`,
   - missing handlers or revoked tokens never burn an approval,
   - `approval.grant`, `ask`, `allow`, and `deny` events appear in
     `plane.audit` with intact hash chain (`plane.audit.verify_chain()`).
5. **Write boundary tests.** Test `threshold - 1` (allowed), `threshold`
   (`ask`), self-approval (denied), missing `approvals:grant` (denied),
   cross-tenant approver (denied), reuse after invocation (`ask`), and
   expiry (`ask`).
