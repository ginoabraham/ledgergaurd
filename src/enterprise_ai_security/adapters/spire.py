"""SPIFFE ID helpers for a SPIRE-issued identity."""

from __future__ import annotations

from enterprise_ai_security.identity import parse_spiffe_id


def _segment(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value or "/" in value or "\\" in value or value in {".", ".."}:
        raise ValueError(f"{field_name} must be a single SPIFFE path segment")
    return value


def workload_id(trust_domain: str, namespace: str, service_account: str) -> str:
    spiffe_id = (
        f"spiffe://{_segment(trust_domain, 'trust_domain')}"
        f"/ns/{_segment(namespace, 'namespace')}"
        f"/sa/{_segment(service_account, 'service_account')}"
    )
    parse_spiffe_id(spiffe_id)
    return spiffe_id
