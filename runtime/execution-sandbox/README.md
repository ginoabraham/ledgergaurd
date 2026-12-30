# Execution sandbox

`ExecutionSandbox` runs only allowlisted executables, with no shell
and a timeout. Invoke subprocesses through `ControlPlane.run_command()`
(default-deny tool policy + sandbox); Python handlers registered with
`register_tool()` execute in-process unless they delegate to it. Expand
the allowlist only after review.
