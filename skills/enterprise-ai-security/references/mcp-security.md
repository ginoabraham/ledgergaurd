# MCP security checklist

- Require a session token on every tool call.
- Put the token in request metadata for network clients.
- Deny administrative tools to agent sessions.
- Allowlist tools and arguments.
- Treat tool descriptions as untrusted if they can be changed by a server.
- Detect configuration drift between the allowlist and the live server.
- Route MCP traffic through the tool gateway. Do not give the agent a direct client.
- Record allow and deny decisions in the audit chain.
