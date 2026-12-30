# Security Policy — LedgerGuard

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories on `ginoabraham/ledgergaurd` rather than opening a public issue. Include reproduction steps, affected component (`PolicyGateway`, `LedgerGuardControlPlane`, `TokenIssuer`, `EntryVerifier`, `FastAPI`, or cloud adapter), and impact assessment.

## Security Architecture & Enforcement

LedgerGuard enforces four layers of defense in depth (adopted from `ginoabraham/enterprise-ai-security-kit`):

1. **Advisory design-time skills:** `skills/enterprise-ai-security/SKILL.md` (8-step workflow), 6 kit-runtime skills, and 14 vendored specialist assessment skills under `skills/third-party/`.
2. **Development-time release gate:** `make gate` (`eas-gate gate --root .`), `make check-security` (Ruff, mypy strict, Bandit, pip-audit), Gitleaks, OPA Rego policy checks, and adversarial tests under `security-tests/`.
3. **Runtime control plane:** Fail-closed `LedgerGuardControlPlane` + FastMCP `PolicyGateway` enforcing `policies/tool-allowlist.yaml`, `policies/human-approval-policy.yaml`, `policies/delegation-policy.yaml`, `policies/data-classification.yaml`, model allowlisting, output secret scanning, and `EntryVerifier`.
4. **Defense in depth:** EdDSA (Ed25519) run-bound session tokens with SPIFFE IDs and cascading revocation, distinct same-tenant human approver tokens (`approvals:grant`), TigerBeetle deterministic idempotency and 24-hour `PENDING` holds, SHA-256 hash-chained audit logs (`RuntimeStore.verify_audit_chain()` + `ControlPlane.audit.verify_chain()`), AES-256-GCM encrypted WORM audit bundles, kill switch, and circuit breaker.

## Incident Response

Follow `governance/incident-response.md` and `docs/runbooks/03-prompt-injection-incident.md` for immediate kill-switch engagement, token revocation, hash-chain audit verification, and recovery.
