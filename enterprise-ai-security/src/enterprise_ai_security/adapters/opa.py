"""Optional Open Policy Agent HTTP adapter."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse


def _require_http_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise RuntimeError("OPA URL must be http or https")


def evaluate(opa_url: str, path: str, input_doc: dict[str, Any], *, timeout_seconds: int = 2) -> Any:
    _require_http_url(opa_url)
    request = urllib.request.Request(  # noqa: S310
        f"{opa_url.rstrip('/')}/v1/data/{path.lstrip('/')}",
        data=json.dumps({"input": input_doc}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:  # noqa: S310  # nosec B310
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError("OPA evaluation failed closed") from exc
    if "result" not in payload:
        raise RuntimeError("OPA returned no result; failing closed")
    return payload["result"]
