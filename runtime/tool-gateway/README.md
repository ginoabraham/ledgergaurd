# Tool gateway

Agents receive governed wrappers, not raw tools. `govern()` and
`ControlPlane.invoke_tool()` validate the session, scopes, arguments,
and amount before the handler runs.

Administrative tools stay registered in policy as `admin: true` and
are denied to agent sessions.
