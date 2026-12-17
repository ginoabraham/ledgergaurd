"""EdDSA session tokens. Issuers hold the private key; verifiers hold only the public key.

Each token carries a `jti` recorded in SQLite and bound to the run id in the claims. A verifier that
can check a signature cannot mint a new token.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from typing import Any, Protocol

import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ledgerguard.config import Settings, get_settings
from ledgerguard.domain.exceptions import AuthenticationError

AGENT_SCOPES = ("ledger:read", "policy:read", "ledger:draft", "ledger:write_limited")
_REQUIRED_CLAIMS = ("sub", "role", "scopes", "max_usd_limit", "run_id", "exp", "jti")


class SessionJtiStore(Protocol):
    def record_session_jti(self, *, jti: str, run_id: str, subject: str, expires_at: int) -> None: ...

    def get_session_jti(self, jti: str) -> dict[str, Any] | None: ...


class MemorySessionJtiStore:
    """In-memory jti registry for unit tests that do not open SQLite."""

    def __init__(self) -> None:
        self._rows: dict[str, dict[str, Any]] = {}

    def record_session_jti(self, *, jti: str, run_id: str, subject: str, expires_at: int) -> None:
        self._rows[jti] = {
            "jti": jti,
            "run_id": run_id,
            "subject": subject,
            "expires_at": expires_at,
            "revoked": 0,
        }

    def get_session_jti(self, jti: str) -> dict[str, Any] | None:
        row = self._rows.get(jti)
        return dict(row) if row is not None else None


def ed25519_private_key(material: str) -> Ed25519PrivateKey:
    """Load a PKCS8 PEM private key, or derive an Ed25519 key from a local seed string.

    The seed path keeps `LOCAL_JWT_SIGNING_KEY` and the secrets-manager value working without storing
    an HMAC secret that verifiers would also need.
    """
    stripped = material.strip()
    if "BEGIN" in stripped:
        loaded = serialization.load_pem_private_key(stripped.encode(), password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise AuthenticationError("JWT signing key must be an Ed25519 private key")
        return loaded
    seed = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"ledgerguard-session-eddsa-v1",
        info=b"jwt-signing",
    ).derive(stripped.encode())
    return Ed25519PrivateKey.from_private_bytes(seed)


@dataclass
class SessionClaims:
    sub: str
    role: str
    scopes: frozenset[str]
    max_usd_limit_cents: int
    run_id: str
    exp: int
    jti: str


class TokenIssuer:
    """Signs with EdDSA when it holds a private key, and always verifies with the public key only."""

    def __init__(
        self,
        signing_key: str | None = None,
        settings: Settings | None = None,
        *,
        registry: SessionJtiStore | None = None,
        private_key: Ed25519PrivateKey | None = None,
        public_key: Ed25519PublicKey | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._registry: SessionJtiStore = registry if registry is not None else MemorySessionJtiStore()
        self._private: Ed25519PrivateKey | None = private_key
        if self._private is None and signing_key:
            self._private = ed25519_private_key(signing_key)
        if self._private is not None:
            self._public = self._private.public_key()
        elif public_key is not None:
            self._public = public_key
        else:
            raise AuthenticationError("session verification requires an Ed25519 public key")

    @property
    def can_issue(self) -> bool:
        return self._private is not None

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._public

    def for_verifier(self) -> TokenIssuer:
        """Return a verifier that shares the jti registry and holds only the public key."""
        return TokenIssuer(settings=self.settings, registry=self._registry, public_key=self._public)

    def issue(
        self,
        *,
        run_id: str,
        subject: str = "ledgerguard-agent",
        role: str = "ap_agent",
        scopes: tuple[str, ...] = AGENT_SCOPES,
        max_usd_limit_cents: int | None = None,
        ttl_seconds: int | None = None,
    ) -> str:
        if self._private is None:
            raise AuthenticationError("this component holds only the public key and cannot mint tokens")
        now = int(time.time())
        exp = now + (ttl_seconds if ttl_seconds is not None else self.settings.jwt_ttl_seconds)
        jti = str(uuid.uuid4())
        self._registry.record_session_jti(jti=jti, run_id=run_id, subject=subject, expires_at=exp)
        payload = {
            "sub": subject,
            "role": role,
            "scopes": list(scopes),
            "max_usd_limit": max_usd_limit_cents
            if max_usd_limit_cents is not None
            else self.settings.auto_post_limit_cents,
            "run_id": run_id,
            "jti": jti,
            "iat": now,
            "exp": exp,
        }
        token = jwt.encode(payload, self._private, algorithm="EdDSA")
        return token if isinstance(token, str) else token.decode()

    def verify(self, token: str) -> SessionClaims:
        try:
            payload = jwt.decode(token, self._public, algorithms=["EdDSA"])
        except jwt.ExpiredSignatureError as exc:
            raise AuthenticationError("session token expired") from exc
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError("session token invalid") from exc
        if not isinstance(payload, dict):
            raise AuthenticationError("session token payload is not an object")
        for claim in _REQUIRED_CLAIMS:
            if claim not in payload:
                raise AuthenticationError(f"session token missing claim {claim}")
        limit = payload["max_usd_limit"]
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise AuthenticationError("max_usd_limit must be integer cents")
        scopes = payload["scopes"]
        if not isinstance(scopes, list):
            raise AuthenticationError("scopes must be a list")
        jti = str(payload["jti"])
        run_id = str(payload["run_id"])
        row = self._registry.get_session_jti(jti)
        if row is None:
            raise AuthenticationError("session token is not recorded for this run")
        if int(row.get("revoked") or 0):
            raise AuthenticationError("session token has been revoked")
        if str(row["run_id"]) != run_id:
            raise AuthenticationError("session token is not bound to this run")
        return SessionClaims(
            sub=str(payload["sub"]),
            role=str(payload["role"]),
            scopes=frozenset(str(scope) for scope in scopes),
            max_usd_limit_cents=limit,
            run_id=run_id,
            exp=int(payload["exp"]),
            jti=jti,
        )
