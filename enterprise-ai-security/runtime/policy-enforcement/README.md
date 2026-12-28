# Policy enforcement

The native engine loads `policies/tool-allowlist.yaml` and denies by
default.

`policies/agent-authorization.rego` is the OPA equivalent. Use
`adapters.opa.evaluate` when an OPA server is available. If OPA fails,
deny the action.
