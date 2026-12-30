"""EdDSA session tokens. Issuers hold the private key; verifiers hold only the public key.

Each token carries a `jti` recorded in SQLite and bound to the run id, tenant, SPIFFE workload id,
and optional delegation chain in the claims. A verifier that can check a signature cannot mint a
new token. Revoking a parent token cascades to all delegated child tokens.
"""

from __future__ import annotations

import re
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol

import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from enterprise_ai_security.delegation import DelegationPolicy
from enterprise_ai_security.exceptions import DelegationError, UnauthenticatedError
from enterprise_ai_security.identity import parse_spiffe_id
from ledgerguard.config import Settings, get_settings
from ledgerguard.domain.exceptions import AuthenticationError, ScopeViolationError

AGENT_SCOPES = ("ledger:read", "policy:read", "ledger:draft", "ledger:write_limited")
APPROVER_SCOPES = ("approvals:grant",)
_REQUIRED_CLAIMS = ("sub", "role", "scopes", "max_usd_limit", "run_id", "exp", "jti")
_SAFE_SPIFFE_SEGMENT = re.compile(r"[^A-Za-z0-9._-]+")


def _is_admin_scope(scope: str) -> bool:
    lowered = scope.strip().lower()
    return lowered.startswith("admin:") or lowered.endswith(":admin") or lowered == "agent:admin"


def default_agent_spiffe_id(trust_domain: str, agent_id: str) -> str:
    safe_agent = _SAFE_SPIFFE_SEGMENT.sub("-", agent_id).strip("-") or "ap-agent"
    return f"spiffe://{trust_domain}/ns/agents/sa/{safe_agent}"


def default_approver_spiffe_id(trust_domain: str, subject: str) -> str:
    safe_subject = _SAFE_SPIFFE_SEGMENT.sub("-", subject).strip("-") or "approver"
    return f"spiffe://{trust_domain}/ns/approvers/sa/{safe_subject}"


class SessionJtiStore(Protocol):
    def record_session_jti(
        self,
        *,
        jti: str,
        run_id: str,
        subject: str,
        expires_at: int,
        parent_jti: str = "",
        tenant_id: str = "tenant-default",
        spiffe_id: str = "",
        delegation_depth: int = 0,
    ) -> None: ...

    def get_session_jti(self, jti: str) -> dict[str, Any] | None: ...

    def revoke_session_jti(self, jti: str) -> list[str]: ...


class MemorySessionJtiStore:
    """In-memory jti registry for unit tests that do not open SQLite."""

    def __init__(self) -> None:
        self._rows: dict[str, dict[str, Any]] = {}

    def record_session_jti(
        self,
        *,
        jti: str,
        run_id: str,
        subject: str,
        expires_at: int,
        parent_jti: str = "",
        tenant_id: str = "tenant-default",
        spiffe_id: str = "",
        delegation_depth: int = 0,
    ) -> None:
        self._rows[jti] = {
            "jti": jti,
            "run_id": run_id,
            "subject": subject,
            "expires_at": expires_at,
            "revoked": 0,
            "parent_jti": parent_jti,
            "tenant_id": tenant_id,
            "spiffe_id": spiffe_id,
            "delegation_depth": delegation_depth,
        }

    def get_session_jti(self, jti: str) -> dict[str, Any] | None:
        row = self._rows.get(jti)
        return dict(row) if row is not None else None

    def revoke_session_jti(self, jti: str) -> list[str]:
        revoked: list[str] = []
        queue = [jti]
        seen: set[str] = set()
        while queue:
            current = queue.pop(0)
            if current in seen:
                continue
            seen.add(current)
            row = self._rows.get(current)
            if row is not None:
                row["revoked"] = 1
                revoked.append(current)
            for candidate_jti, candidate in self._rows.items():
                if candidate.get("parent_jti") == current and candidate_jti not in seen:
                    queue.append(candidate_jti)
        return revoked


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
    tenant_id: str = "tenant-default"
    agent_id: str = "ledgerguard-agent"
    spiffe_id: str = "spiffe://ledgerguard.local/ns/agents/sa/ledgerguard-agent"
    delegation_depth: int = 0
    parent_jti: str = ""


class TokenIssuer:
    """Signs with EdDSA when it holds a private key, and always verifies with the public key only."""

    def __init__(
        self,
        signing_key: str | None = None,
        settings: Settings | None = None,
        *,
        registry: SessionJtiStore | None = None,
        signer: Ed25519PrivateKey | None = None,
        verifier: Ed25519PublicKey | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._registry: SessionJtiStore = registry if registry is not None else MemorySessionJtiStore()
        self._private: Ed25519PrivateKey | None = signer
        if self._private is None and signing_key:
            self._private = ed25519_private_key(signing_key)
        if self._private is not None:
            self._public = self._private.public_key()
        elif verifier is not None:
            self._public = verifier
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
        return TokenIssuer(settings=self.settings, registry=self._registry, verifier=self._public)

    def issue(
        self,
        *,
        run_id: str,
        subject: str = "ledgerguard-agent",
        role: str = "ap_agent",
        scopes: Sequence[str] = AGENT_SCOPES,
        max_usd_limit_cents: int | None = None,
        ttl_seconds: int | None = None,
        tenant_id: str | None = None,
        agent_id: str | None = None,
        spiffe_id: str | None = None,
        delegation_depth: int = 0,
        parent_jti: str = "",
    ) -> str:
        if self._private is None:
            raise AuthenticationError("this component holds only the public key and cannot mint tokens")
        limit = max_usd_limit_cents if max_usd_limit_cents is not None else self.settings.auto_post_limit_cents
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise AuthenticationError("max_usd_limit_cents must be a non-negative integer")
        resolved_tenant = tenant_id if tenant_id is not None else self.settings.tenant_id
        resolved_agent = agent_id if agent_id is not None else subject
        resolved_spiffe = (
            spiffe_id
            if spiffe_id is not None
            else default_agent_spiffe_id(self.settings.spiffe_trust_domain, resolved_agent)
        )
        try:
            parse_spiffe_id(resolved_spiffe)
        except UnauthenticatedError as exc:
            raise AuthenticationError(str(exc)) from exc
        now = int(time.time())
        exp = now + (ttl_seconds if ttl_seconds is not None else self.settings.jwt_ttl_seconds)
        jti = str(uuid.uuid4())
        self._registry.record_session_jti(
            jti=jti,
            run_id=run_id,
            subject=subject,
            expires_at=exp,
            parent_jti=parent_jti,
            tenant_id=resolved_tenant,
            spiffe_id=resolved_spiffe,
            delegation_depth=delegation_depth,
        )
        payload = {
            "sub": subject,
            "role": role,
            "scopes": list(scopes),
            "max_usd_limit": limit,
            "run_id": run_id,
            "tenant_id": resolved_tenant,
            "agent_id": resolved_agent,
            "spiffe_id": resolved_spiffe,
            "delegation_depth": delegation_depth,
            "parent_jti": parent_jti,
            "jti": jti,
            "iat": now,
            "exp": exp,
        }
        token = jwt.encode(payload, self._private, algorithm="EdDSA")
        return token if isinstance(token, str) else token.decode()

    def issue_approver_token(
        self,
        *,
        subject: str,
        run_id: str,
        tenant_id: str | None = None,
        ttl_seconds: int | None = None,
    ) -> str:
        """Issue a non-delegated human approver session token carrying `approvals:grant`."""
        if not subject or not subject.strip():
            raise AuthenticationError("approver subject must be non-empty")
        return self.issue(
            run_id=run_id,
            subject=subject,
            role="approver",
            scopes=APPROVER_SCOPES,
            max_usd_limit_cents=0,
            ttl_seconds=ttl_seconds,
            tenant_id=tenant_id,
            agent_id=f"approval-ui:{subject}",
            spiffe_id=default_approver_spiffe_id(self.settings.spiffe_trust_domain, subject),
            delegation_depth=0,
            parent_jti="",
        )

    def revoke(self, jti: str) -> list[str]:
        """Revoke a session token and cascade revocation to all delegated child tokens."""
        return self._registry.revoke_session_jti(jti)

    def delegate(
        self,
        parent_token: str,
        *,
        child_agent_id: str,
        child_spiffe_id: str,
        scopes: Sequence[str],
        max_usd_limit_cents: int,
        ttl_seconds: int | None = None,
        policy: DelegationPolicy | None = None,
    ) -> str:
        """Attenuate a parent session into a child session enforcing delegation-policy.yaml invariants."""
        rules = policy or DelegationPolicy(max_depth=3, max_ttl_seconds=self.settings.jwt_ttl_seconds)
        parent = self.verify(parent_token)
        if not child_agent_id or not child_agent_id.strip():
            raise DelegationError("child_agent_id must be a non-empty string")
        if parent.delegation_depth >= rules.max_depth:
            raise DelegationError(f"delegation depth exceeds max_depth={rules.max_depth}")
        if isinstance(max_usd_limit_cents, bool) or not isinstance(max_usd_limit_cents, int) or max_usd_limit_cents < 0:
            raise DelegationError("delegated max_usd_limit_cents must be a non-negative integer")
        if max_usd_limit_cents > parent.max_usd_limit_cents:
            raise DelegationError("delegation cannot increase max_amount_cents")
        child_scopes = frozenset(str(s) for s in scopes)
        if not child_scopes:
            raise DelegationError("delegation requires at least one scope")
        if any(_is_admin_scope(s) for s in child_scopes):
            raise DelegationError("delegation cannot grant administrative scopes")
        if not child_scopes.issubset(parent.scopes):
            raise DelegationError("delegation scopes must be a subset of parent scopes")
        try:
            parent_domain, _ = parse_spiffe_id(parent.spiffe_id)
            child_domain, _ = parse_spiffe_id(child_spiffe_id)
        except UnauthenticatedError as exc:
            raise DelegationError(str(exc)) from exc
        if child_domain != parent_domain:
            raise DelegationError("delegation cannot cross SPIFFE trust domains")
        remaining = parent.exp - int(time.time())
        if remaining <= 0:
            raise DelegationError("parent session has expired")
        requested_ttl = rules.max_ttl_seconds if ttl_seconds is None else ttl_seconds
        if isinstance(requested_ttl, bool) or not isinstance(requested_ttl, int) or requested_ttl <= 0:
            raise DelegationError("delegated ttl_seconds must be a positive integer")
        effective_ttl = min(requested_ttl, rules.max_ttl_seconds, remaining)
        return self.issue(
            run_id=parent.run_id,
            subject=parent.sub,
            role=parent.role,
            scopes=tuple(sorted(child_scopes)),
            max_usd_limit_cents=max_usd_limit_cents,
            ttl_seconds=effective_ttl,
            tenant_id=parent.tenant_id,
            agent_id=child_agent_id,
            spiffe_id=child_spiffe_id,
            delegation_depth=parent.delegation_depth + 1,
            parent_jti=parent.jti,
        )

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
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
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
        tenant_id = str(payload.get("tenant_id") or self.settings.tenant_id)
        agent_id = str(payload.get("agent_id") or payload["sub"])
        spiffe_id = str(
            payload.get("spiffe_id") or default_agent_spiffe_id(self.settings.spiffe_trust_domain, agent_id)
        )
        try:
            parse_spiffe_id(spiffe_id)
        except UnauthenticatedError as exc:
            raise AuthenticationError(str(exc)) from exc
        depth_raw = payload.get("delegation_depth", 0)
        if isinstance(depth_raw, bool) or not isinstance(depth_raw, int) or depth_raw < 0:
            raise AuthenticationError("delegation_depth must be a non-negative integer")
        parent_jti = str(payload.get("parent_jti") or "")
        if parent_jti:
            parent_row = self._registry.get_session_jti(parent_jti)
            if parent_row is None or int(parent_row.get("revoked") or 0):
                raise AuthenticationError("parent session token has been revoked")
        return SessionClaims(
            sub=str(payload["sub"]),
            role=str(payload["role"]),
            scopes=frozenset(str(scope) for scope in scopes),
            max_usd_limit_cents=limit,
            run_id=run_id,
            exp=int(payload["exp"]),
            jti=jti,
            tenant_id=tenant_id,
            agent_id=agent_id,
            spiffe_id=spiffe_id,
            delegation_depth=depth_raw,
            parent_jti=parent_jti,
        )


__all__ = [
    "AGENT_SCOPES",
    "APPROVER_SCOPES",
    "MemorySessionJtiStore",
    "ScopeViolationError",
    "SessionClaims",
    "SessionJtiStore",
    "TokenIssuer",
    "default_agent_spiffe_id",
    "default_approver_spiffe_id",
    "ed25519_private_key",
]
