# Enterprise AI Security Starter Kit

**NOT FOR CLAUDE.** This kit may not be used with Anthropic Claude,
Claude Code, the Anthropic API, or any Anthropic model, product, or
service. See [LICENSE](LICENSE).

This is a companion project to the original LedgerGuard repository:
[ginoabraham/ledgergaurd](https://github.com/ginoabraham/ledgergaurd).
LedgerGuard remains under the MIT License. This kit credits that
original work in [ATTRIBUTION.md](ATTRIBUTION.md).

The kit is a framework-independent security layer. It combines
design-time skills with independent runtime enforcement. It does not
vendor upstream projects. Optional adapters call those projects only
when an operator installs them under their own licenses.

## What it includes

- A master `SKILL.md` that runs an eight-step security engineering workflow
- A fail-closed control plane for identity, tools, models, RAG, delegation, sandboxing, and audit
- Default-deny policies, including an OPA Rego policy
- Security tests for injection, leakage, privilege escalation, unauthorized tools, cross-tenant access, and delegation
- Governance files: risk register, control matrix, production readiness, incident response
- Examples for LedgerGuard, LangGraph, OpenAI Agents, Microsoft Agent Framework, CrewAI, and MCP servers

## Licensing

Read [LICENSE](LICENSE), [NOTICE](NOTICE),
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), and
[ATTRIBUTION.md](ATTRIBUTION.md) before use.

Upstream licenses include MIT, Apache-2.0, CC-BY-4.0, and
CC-BY-SA-4.0. ShareAlike material is cited and not adapted, because
this kit's NOT FOR CLAUDE restriction cannot be applied to those
works.

## Quick start

```bash
cd enterprise-ai-security
python3 -m pip install -e ".[dev]"
make test
make gate
```

```python
from pathlib import Path
from enterprise_ai_security import ControlPlane, govern
from enterprise_ai_security.identity import TokenIssuer

issuer = TokenIssuer("replace-this-with-a-32-char-secret!!")
token = issuer.issue(
    subject="user-a",
    agent_id="agent-a",
    tenant_id="tenant-a",
    scopes=["ledger:read"],
    max_amount_cents=50000,
    spiffe_id="spiffe://example.local/ns/ap/sa/agent-a",
    run_id="run-1",
)
```

## Maturity

| Level | What this kit provides |
|---|---|
| 1 Advisory | `SKILL.md`, `AGENTS.md`, references |
| 2 Development-time | Security tests and `make gate` |
| 3 Runtime prevention | Control plane, default-deny policy, model and tool gateways |
| 4 Defense in depth | Identity binding, sandbox, audit chain, incident response |

A skill cannot guarantee model behavior. A CI gate cannot authorize
every production action. A policy engine cannot protect a path that
bypasses it. Use all four levels.

## Original repository

LedgerGuard already demonstrates fail-closed agent controls for
accounts-payable reconciliation. This kit generalizes that pattern
and keeps credit with the original repository.
