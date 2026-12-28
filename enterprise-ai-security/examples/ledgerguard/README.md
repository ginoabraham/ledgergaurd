# LedgerGuard mapping

Original repository: https://github.com/ginoabraham/ledgergaurd
License: MIT

LedgerGuard is the reference application for this kit. The mapping
below shows where the original implementation already enforces a
control that the kit generalizes.

| LedgerGuard | Kit control |
|---|---|
| EdDSA session JWT with run-bound `jti` | `identity.TokenIssuer` |
| FastMCP policy gateway | `ControlPlane.invoke_tool` |
| Scope and amount limits | `policies/tool-allowlist.yaml` |
| Administrative tools denied | `admin: true` tools |
| `<untrusted_invoice_document>` tags | `guardrails.wrap_untrusted` |
| Independent verifier | Release gate and policy checks |
| Human approval hold | `ask` disposition |
| Prompt-injection scenario | `security-tests/prompt-injection` |

LedgerGuard remains MIT-licensed. This kit's NOT FOR CLAUDE license
does not change LedgerGuard.
