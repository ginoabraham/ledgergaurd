"""SPIFFE ID helpers for a SPIRE-issued identity."""

from __future__ import annotations

from enterprise_ai_security.identity import parse_spiffe_id


def workload_id(trust_domain: str, namespace: str, service_account: str) -> str:
    spiffe_id = f"spiffe://{trust_domain}/ns/{namespace}/sa/{service_account}"
    parse_spiffe_id(spiffe_id)
    return spiffe_id
