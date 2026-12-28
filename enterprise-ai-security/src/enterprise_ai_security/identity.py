"""Session identity: signed tokens plus SPIFFE ID binding."""

from __future__ import annotations

import time
import uuid
from typing import Any

import jwt

from enterprise_ai_security.exceptions import UnauthenticatedError
from enterprise_ai_security.models import SessionClaims

SPIFFE_PREFIX = "spiffe://"


def parse_spiffe_id(spiffe_id: str) -> tuple[str, str]:
    if not spiffe_id.startswith(SPIFFE_PREFIX):
        raise UnauthenticatedError("SPIFFE ID must start with spiffe://")
    remainder = spiffe_id[len(SPIFFE_PREFIX) :]
    if "/" not in remainder:
        raise UnauthenticatedError("SPIFFE ID must include a trust domain and path")
    trust_domain, path = remainder.split("/", 1)
    if not trust_domain or not path:
        raise UnauthenticatedError("SPIFFE ID is incomplete")
    return trust_domain, path


class TokenIssuer:
    """HS256 issuer for local and test deployments.

    Production deployments should replace this with SPIRE-issued JWTs or
    X.509 SVIDs and keep the signing key off the agent host.
    """

    def __init__(self, secret: str, *, issuer: str = "enterprise-ai-security") -> None:
        if len(secret) < 32:
            raise ValueError("signing secret must be at least 32 characters")
        self._secret = secret
        self._issuer = issuer
        self._active_jti: dict[str, str] = {}

    def issue(
        self,
        *,
        subject: str,
        agent_id: str,
        tenant_id: str,
        scopes: list[str],
        max_amount_cents: int,
        spiffe_id: str,
        run_id: str,
        ttl_seconds: int = 900,
        delegated_by: str | None = None,
    ) -> str:
        if not isinstance(max_amount_cents, int) or isinstance(max_amount_cents, bool):
            raise TypeError("max_amount_cents must be an int")
        parse_spiffe_id(spiffe_id)
        now = int(time.time())
        jti = str(uuid.uuid4())
        payload: dict[str, Any] = {
            "iss": self._issuer,
            "sub": subject,
            "agent_id": agent_id,
            "tenant_id": tenant_id,
            "scopes": scopes,
            "max_amount_cents": max_amount_cents,
            "spiffe_id": spiffe_id,
            "run_id": run_id,
            "jti": jti,
            "iat": now,
            "exp": now + ttl_seconds,
        }
        if delegated_by is not None:
            payload["delegated_by"] = delegated_by
        token = jwt.encode(payload, self._secret, algorithm="HS256")
        self._active_jti[jti] = run_id
        return token

    def verify(self, token: str, *, expected_run_id: str | None = None) -> SessionClaims:
        if not token:
            raise UnauthenticatedError("missing session token")
        try:
            payload = jwt.decode(
                token,
                self._secret,
                algorithms=["HS256"],
                issuer=self._issuer,
                options={"require": ["exp", "iat", "sub", "jti"]},
            )
        except jwt.PyJWTError as exc:
            raise UnauthenticatedError("session token is invalid") from exc
        jti = str(payload["jti"])
        run_id = str(payload.get("run_id", ""))
        recorded = self._active_jti.get(jti)
        if recorded is None or recorded != run_id:
            raise UnauthenticatedError("session token is not bound to an active run")
        if expected_run_id is not None and expected_run_id != run_id:
            raise UnauthenticatedError("session token run mismatch")
        scopes_raw = payload.get("scopes", [])
        if not isinstance(scopes_raw, list):
            raise UnauthenticatedError("session token scopes are invalid")
        max_amount = payload.get("max_amount_cents")
        if not isinstance(max_amount, int) or isinstance(max_amount, bool):
            raise UnauthenticatedError("session token amount limit is invalid")
        spiffe_id = str(payload.get("spiffe_id", ""))
        parse_spiffe_id(spiffe_id)
        delegated = payload.get("delegated_by")
        return SessionClaims(
            subject=str(payload["sub"]),
            agent_id=str(payload.get("agent_id", "")),
            tenant_id=str(payload.get("tenant_id", "")),
            scopes=frozenset(str(scope) for scope in scopes_raw),
            max_amount_cents=max_amount,
            spiffe_id=spiffe_id,
            run_id=run_id,
            delegated_by=str(delegated) if delegated else None,
        )

    def revoke(self, token: str) -> None:
        try:
            payload = jwt.decode(
                token,
                self._secret,
                algorithms=["HS256"],
                issuer=self._issuer,
                options={"verify_exp": False},
            )
        except jwt.PyJWTError:
            return
        self._active_jti.pop(str(payload.get("jti", "")), None)
