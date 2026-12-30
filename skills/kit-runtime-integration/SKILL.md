---
name: kit-runtime-integration
description: >
  Wire an AI application, agent framework, or MCP server onto the Enterprise
  AI Security Kit ControlPlane, govern() wrapper, ModelGateway, and YAML
  policies, and map security review findings to runtime controls.
license: MIT
---

# Kit Runtime Integration

Use this skill after assessment skills identify risks, or whenever you add
a tool, model call, retrieval path, or agent framework integration to an
application adopting this kit.

## Procedure

1. **Inventory execution paths.** List every model call, tool handler,
   document lookup, delegation call, and subprocess invocation. Confirm no
   agent or graph receives an unwrapped tool handle or direct model client.
2. **Author policy files.** Copy and customize:
   - `policies/tool-allowlist.yaml`: `default_action: deny`, explicit
     `allowed_models`, every tool's `scopes`, `allowed_arguments`,
     `max_amount_cents` (integer minor units), `require_approval_above_cents`,
     and `admin: true` for administrative actions.
   - `policies/human-approval-policy.yaml`: `required_when`, `timeout_seconds`,
     and `on_timeout: deny`.
   - `policies/delegation-policy.yaml`: `max_depth`, `max_ttl_seconds`, and
     locked `true` delegation invariants.
   - `policies/data-classification.yaml`: classification-to-scope and
     `model_export` rules.
3. **Construct `ControlPlane` with a real model backend.** Pass
   `model=<callable>` to `ControlPlane(..., model=...)` instead of mutating
   `plane.models._model`. Register every tool via `plane.register_tool()`.
4. **Route every call through the gateway.**
   - Tools: `plane.invoke_tool(token, call, approval_id=...)` or `govern()`.
   - Model requests: `plane.complete(token, model_id=..., user_text=..., ...)`
     (never bypass `ModelGateway`).
   - Retrieval: `plane.retrieve()` or `plane.retrieve_for_model()`.
   - Subprocesses: `plane.run_command()` (see `kit-sandbox-operations`).
5. **Map findings to controls.** Record each finding in
   `governance/control-matrix.yaml` and `governance/risk-register.yaml` with
   the enforcing module, policy rule, and regression test.
6. **Verify fail-closed behavior.** Run `make test`, `make lint`, and
   `make gate`. Confirm missing tokens, unlisted tools/models, floats,
   negatives, and mismatched `amount_cents` are denied and logged in
   `plane.audit`.

## Related skills

- `kit-human-approval`, `kit-identity-delegation`, `kit-secure-rag`,
  `kit-sandbox-operations`
- Optional side-path adapters (OPA, OpenFGA, SPIRE, AGT, NeMo, Agentgateway,
  Promptfoo) live under `src/enterprise_ai_security/adapters/` and are never
  active unless wired explicitly.
