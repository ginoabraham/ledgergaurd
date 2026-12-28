"""Optional OpenFGA check adapter."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse


def check(
    api_url: str,
    store_id: str,
    *,
    user: str,
    relation: str,
    obj: str,
    timeout_seconds: int = 2,
) -> bool:
    parsed = urlparse(api_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise RuntimeError("OpenFGA URL must be http or https")
    body: dict[str, Any] = {"tuple_key": {"user": user, "relation": relation, "object": obj}}
    request = urllib.request.Request(  # noqa: S310
        f"{api_url.rstrip('/')}/stores/{store_id}/check",
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:  # noqa: S310  # nosec B310
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError("OpenFGA check failed closed") from exc
    return bool(payload.get("allowed", False))
