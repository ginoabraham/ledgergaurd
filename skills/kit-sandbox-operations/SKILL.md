---
name: kit-sandbox-operations
description: >
  Configure ExecutionSandbox, ControlPlane.run_command(), circuit-breaker
  half-open recovery, kill-switch drills, and incident response verification
  for Enterprise AI Security Kit deployments.
license: MIT
---

# Kit Sandbox, Kill Switch, and Circuit Breaker Operations

Use this skill when an agent needs to invoke OS subprocesses, or when
reviewing availability, blast-radius containment, and incident-response
readiness.

## Procedure

1. **Keep the default allowlist empty.** `ExecutionSandbox()` defaults to
   `frozenset()` (deny all). Add only reviewed, explicit absolute executable
   paths (avoid bare interpreter names like `python3` unless the OS
   container itself isolates filesystem, CPU, and network access).
2. **Route subprocesses through `ControlPlane.run_command()`.**
   - Remember that Python handlers registered via `register_tool()` execute
     in-process; they are **not** OS-sandboxed unless they delegate to
     `plane.run_command()` or `ExecutionSandbox.run()`.
   - Opt in by adding `run_command` (or a custom `tool_name`) with explicit
     `scopes` and `allowed_arguments: [argv]` (or `[argv, cwd]` when passing
     `cwd`) in `policies/tool-allowlist.yaml`.
   - Set a positive integer `timeout_seconds` and `max_output_bytes`,
     configure `allowed_cwds` before passing `cwd` (otherwise `cwd` overrides
     fail closed), and pass `argv` as a list or tuple of strings.
     `ExecutionSandbox` scrubs inherited environment variables down to
     sanitized `PATH` (excluding relative and world-writable directories) and
     locale keys.
3. **Verify kill-switch and circuit-breaker behavior.**
   - Engaging `plane.breaker.kill()` (or setting `kill_switch: true` in
     `tool-allowlist.yaml`) must block `approve`, `invoke_tool`, `run_command`,
     `complete`, `retrieve`, `retrieve_for_model`, and `delegate_session` with
     `KillSwitchError`, and cause dry-run `authorize_tool()` to return
     `Decision(disposition="deny", code="KILL_SWITCH")`.
   - Under transient outages, confirm half-open state admits a single probe:
     - backend/handler success closes the breaker (`record_success()`),
     - unexpected backend/handler failure re-opens it (`record_failure()`),
     - `SecurityError` (including `SandboxError`) or `ask` exits call
       `release_probe()` so the breaker never wedges closed and attacker
       probing cannot trip it globally.
   - Dry-run `authorize_tool()` uses `breaker.check()` and must not acquire
     the probe.
4. **Run an incident-response drill.** Follow
   `governance/incident-response.md`: engage kill switch, revoke active
   tokens (verifying child cascade), export and verify
   `plane.audit.verify_chain()`, trace `subject`, `actor`, `spiffe_id`,
   `tenant_id`, and `run_id`, and confirm `make gate` passes before
   re-enabling traffic.
