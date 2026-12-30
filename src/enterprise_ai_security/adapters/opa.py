"""Optional Open Policy Agent HTTP adapter."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import unquote, urlparse

from enterprise_ai_security.exceptions import PolicyDeniedError

DEFAULT_MAX_RESPONSE_BYTES = 1_048_576


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _require_http_url(url: str, *, require_tls: bool = True) -> None:
    parsed = urlparse(url)
    allowed = {"https"} if require_tls else {"http", "https"}
    if parsed.scheme not in allowed or not parsed.netloc:
        raise PolicyDeniedError("OPA URL must use https" if require_tls else "OPA URL must be http or https")
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise PolicyDeniedError("OPA URL must not contain query, fragment, or userinfo")


def _validate_path(path: str) -> str:
    if not isinstance(path, str) or not path or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in path):
        raise PolicyDeniedError("OPA path is invalid")
    decoded = unquote(path)
    for candidate in (path, decoded):
        if (
            candidate.startswith("/")
            or candidate.endswith("/")
            or "\\" in candidate
            or "?" in candidate
            or "#" in candidate
            or "%" in candidate
        ):
            raise PolicyDeniedError("OPA path is invalid")
        segments = candidate.split("/")
        if any(not segment or segment in {".", ".."} for segment in segments):
            raise PolicyDeniedError("OPA path is invalid")
    return path


def _validate_headers(bearer_token: str | None) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if bearer_token is not None:
        if (
            not isinstance(bearer_token, str)
            or not bearer_token.strip()
            or "\r" in bearer_token
            or "\n" in bearer_token
        ):
            raise PolicyDeniedError("OPA bearer_token is invalid")
        headers["Authorization"] = f"Bearer {bearer_token}"
    return headers


def evaluate(
    opa_url: str,
    path: str,
    input_doc: dict[str, Any],
    *,
    timeout_seconds: int | float = 2,
    require_tls: bool = True,
    bearer_token: str | None = None,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
) -> Any:
    _require_http_url(opa_url, require_tls=require_tls)
    safe_path = _validate_path(path)
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
        raise PolicyDeniedError("OPA timeout_seconds must be positive")
    if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or max_response_bytes <= 0:
        raise PolicyDeniedError("OPA max_response_bytes must be a positive integer")
    headers = _validate_headers(bearer_token)
    try:
        encoded = json.dumps({"input": input_doc}, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise PolicyDeniedError("OPA input must be strictly JSON-serializable") from exc
    request = urllib.request.Request(  # noqa: S310
        f"{opa_url.rstrip('/')}/v1/data/{safe_path}",
        data=encoded,
        headers=headers,
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout_seconds) as response:
            status = getattr(response, "status", 200)
            if not (200 <= status < 300):
                raise PolicyDeniedError("OPA returned a non-2xx status")
            raw = response.read(max_response_bytes + 1)
            if len(raw) > max_response_bytes:
                raise PolicyDeniedError("OPA response exceeded size limit")
            payload = json.loads(raw.decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyDeniedError("OPA evaluation failed closed") from exc
    if not isinstance(payload, dict) or "result" not in payload:
        raise PolicyDeniedError("OPA returned no result; failing closed")
    return payload["result"]
