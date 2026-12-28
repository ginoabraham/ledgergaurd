# MCP server

Place the kit tool gateway in front of every MCP tool handler.

- Read the session token from request metadata.
- Reject missing tokens with 401.
- Reject unknown or administrative tools with 403.
- Record the decision in the audit chain.

See `skills/enterprise-ai-security/references/mcp-security.md`.
