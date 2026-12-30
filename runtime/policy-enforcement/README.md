# Policy enforcement

The default runtime enforcement path is YAML-only: `ControlPlane` loads
`policies/tool-allowlist.yaml`, `human-approval-policy.yaml`, and
`delegation-policy.yaml` and denies by default.

`policies/agent-authorization.rego` and `adapters.opa.evaluate` are an
**optional side path**—they are not invoked by `ControlPlane` unless an
adopting application deploys an OPA server and wires the adapter in. If
OPA fails or returns no result, fail closed.

Required input fields for `enterprise.agent.authz.allow`: `token.valid`,
`kill_switch`, `session.tenant_id`, `session.scopes`,
`session.max_amount_cents`, `resource.tenant_id`, `tool.admin`,
`tool.scopes`, `tool.amount_cents`, `tool.max_amount_cents`, and
(when `tool.arguments` is present) `tool.allowed_arguments`.
