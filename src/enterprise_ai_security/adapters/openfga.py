"""Optional OpenFGA check adapter."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from enterprise_ai_security.exceptions import PolicyDeniedError

_STORE_ID = re.compile(r"^[A-Za-z0-9_-]+$")
DEFAULT_MAX_RESPONSE_BYTES = 1_048_576


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def check(
    api_url: str,
    store_id: str,
    *,
    user: str,
    relation: str,
    obj: str,
    timeout_seconds: int | float = 2,
    require_tls: bool = True,
    bearer_token: str | None = None,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
) -> bool:
    parsed = urlparse(api_url)
    allowed_schemes = {"https"} if require_tls else {"http", "https"}
    if parsed.scheme not in allowed_schemes or not parsed.netloc:
        raise PolicyDeniedError("OpenFGA URL must use https" if require_tls else "OpenFGA URL must be http or https")
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise PolicyDeniedError("OpenFGA URL must not contain query, fragment, or userinfo")
    if not isinstance(store_id, str) or not _STORE_ID.fullmatch(store_id):
        raise PolicyDeniedError("OpenFGA store_id is invalid")
    for field_name, value in (("user", user), ("relation", relation), ("obj", obj)):
        if not isinstance(value, str) or not value.strip():
            raise PolicyDeniedError(f"OpenFGA {field_name} must be a non-empty string")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
        raise PolicyDeniedError("OpenFGA timeout_seconds must be positive")
    if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or max_response_bytes <= 0:
        raise PolicyDeniedError("OpenFGA max_response_bytes must be a positive integer")
    headers = {"Content-Type": "application/json"}
    if bearer_token is not None:
        if (
            not isinstance(bearer_token, str)
            or not bearer_token.strip()
            or "\r" in bearer_token
            or "\n" in bearer_token
        ):
            raise PolicyDeniedError("OpenFGA bearer_token is invalid")
        headers["Authorization"] = f"Bearer {bearer_token}"
    body: dict[str, Any] = {"tuple_key": {"user": user, "relation": relation, "object": obj}}
    try:
        encoded = json.dumps(body, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise PolicyDeniedError("OpenFGA request body must be strictly JSON-serializable") from exc
    request = urllib.request.Request(  # noqa: S310
        f"{api_url.rstrip('/')}/stores/{store_id}/check",
        data=encoded,
        headers=headers,
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout_seconds) as response:
            status = getattr(response, "status", 200)
            if not (200 <= status < 300):
                raise PolicyDeniedError("OpenFGA returned a non-2xx status")
            raw = response.read(max_response_bytes + 1)
            if len(raw) > max_response_bytes:
                raise PolicyDeniedError("OpenFGA response exceeded size limit")
            payload = json.loads(raw.decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyDeniedError("OpenFGA check failed closed") from exc
    if not isinstance(payload, dict):
        return False
    allowed = payload.get("allowed")
    return isinstance(allowed, bool) and allowed is True
