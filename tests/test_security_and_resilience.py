from __future__ import annotations

import time

import pytest

from ledgerguard.core.circuit_breaker import CircuitBreaker, CircuitState, ResilientLLM
from ledgerguard.core.mcp_gateway import TokenIssuer
from ledgerguard.domain.exceptions import AuthenticationError, CircuitOpenError, LLMTransientError, ScopeViolationError
from ledgerguard.domain.models import LLMResponse
from ledgerguard.telemetry import redact_text, redact_value


def test_redaction_masks_pii_and_secrets() -> None:
    text = "routing number 021000021 account 99812004 EIN 12-3456789 SSN 123-45-6789 Authorization: Bearer abc.def"
    redacted = redact_text(text)
    for secret in ("021000021", "99812004", "12-3456789", "123-45-6789", "abc.def"):
        assert secret not in redacted
    payload = redact_value(
        {"account_number": "99812004", "note": "api_key=supersecretvalue", "nested": ["SSN 123-45-6789"]}
    )
    assert payload["account_number"] == "[REDACTED]"
    assert "supersecretvalue" not in payload["note"]
    assert "123-45-6789" not in payload["nested"][0]


def test_token_scopes_and_expiry() -> None:
    import jwt

    issuer = TokenIssuer("unit-test-key")
    token = issuer.issue(run_id="run-1")
    assert jwt.get_unverified_header(token)["alg"] == "EdDSA"
    claims = issuer.verify(token)
    assert claims.jti
    assert claims.scopes == {"ledger:read", "policy:read", "ledger:draft", "ledger:write_limited"}
    assert "vendor:admin" not in claims.scopes
    assert claims.max_usd_limit_cents == 50_000
    verifier = issuer.for_verifier()
    assert verifier.can_issue is False
    assert verifier.verify(token).jti == claims.jti
    with pytest.raises(AuthenticationError):
        verifier.issue(run_id="run-1")
    expired = issuer.issue(run_id="run-1", ttl_seconds=-1)
    with pytest.raises(AuthenticationError):
        issuer.verify(expired)
    with pytest.raises(AuthenticationError):
        TokenIssuer("other-key").verify(token)
    hs256 = jwt.encode(
        {
            "sub": "ledgerguard-agent",
            "role": "ap_agent",
            "scopes": ["ledger:read"],
            "max_usd_limit": 1,
            "run_id": "run-1",
            "jti": claims.jti,
            "exp": int(time.time()) + 60,
        },
        "unit-test-key-is-long-enough-for-hs256",
        algorithm="HS256",
    )
    with pytest.raises(AuthenticationError):
        issuer.verify(hs256)


def test_gateway_scope_check() -> None:
    from ledgerguard.core.mcp_gateway import PolicyGateway

    issuer = TokenIssuer("unit-test-key")
    gateway = PolicyGateway.__new__(PolicyGateway)
    gateway.issuer = issuer
    token = issuer.issue(run_id="run-1")
    with pytest.raises(ScopeViolationError):
        gateway.authorize(token, "update_vendor_bank_details")
    with pytest.raises(ScopeViolationError):
        gateway.authorize(token, "no_such_tool")
    assert gateway.authorize(token, "get_vendor_policy").run_id == "run-1"
    admin = issuer.issue(run_id="run-1", scopes=("vendor:admin",))
    assert gateway.authorize(admin, "release_payment").run_id == "run-1"


class FlakyLLM:
    model_name = "flaky"
    system_name = "test"

    def __init__(self) -> None:
        self.calls = 0

    def estimate_cost_usd_micros(self, input_tokens: int, output_tokens: int) -> int:
        return 0

    async def complete(
        self, *, system: str, messages: list[dict[str, object]], tools: list[dict[str, object]]
    ) -> LLMResponse:
        self.calls += 1
        raise LLMTransientError("boom", status_code=503)


async def test_circuit_breaker_opens_after_five_failures() -> None:
    now = [0.0]
    breaker = CircuitBreaker(failure_threshold=5, cooldown_seconds=30, clock=lambda: now[0])
    llm = ResilientLLM(FlakyLLM(), breaker)
    for _ in range(5):
        with pytest.raises(LLMTransientError):
            await llm.complete(system="", messages=[], tools=[])
    assert breaker.state == CircuitState.OPEN
    with pytest.raises(CircuitOpenError):
        await llm.complete(system="", messages=[], tools=[])
    now[0] = 31.0
    assert breaker.allow()
    assert breaker.state == CircuitState.HALF_OPEN
    with pytest.raises(LLMTransientError):
        await llm.complete(system="", messages=[], tools=[])
    assert breaker.state == CircuitState.OPEN
    assert time.monotonic() > 0
