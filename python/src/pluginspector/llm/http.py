"""HTTP for LLM providers: the one endpoint the user chose, nothing else.

HTTPS only, except plain http to this machine (Ollama, a local OpenAI-compatible server).
Redirects are never followed, responses are capped, and errors never repeat the request.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import IO, Any
from urllib.parse import urlsplit

from pluginspector import __version__
from pluginspector.llm.providers.base import ProviderError

TIMEOUT = 180.0  # a request can hold 24,000 tokens to read
LOCAL_TIMEOUT = 900.0  # a model on this computer, maybe without a graphics card
MAX_BYTES = 2 * 1024 * 1024
LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost"})

Opener = Callable[[urllib.request.Request, float], IO[bytes]]


def check_endpoint(url: str) -> None:
    parts = urlsplit(url)
    host = parts.hostname
    ok = bool(host) and (parts.scheme == "https" or (parts.scheme == "http" and host in LOOPBACK))
    if not ok:
        raise ProviderError(
            "unavailable", f"refusing LLM endpoint {url}: https only (plain http to localhost)"
        )


def host_of(url: str) -> str:
    parts = urlsplit(url)
    return parts.netloc.rpartition("@")[2] or "?"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(  # type: ignore[no-untyped-def]
        self, req, fp, code, msg, headers, newurl
    ):
        return None  # urllib then raises HTTPError for the 3xx


_OPENER = urllib.request.build_opener(_NoRedirect())


def _urlopen(req: urllib.request.Request, timeout: float) -> IO[bytes]:
    return _OPENER.open(req, timeout=timeout)  # type: ignore[no-any-return]


# Tests replace this to stand in for the network.
default_opener: Opener = _urlopen


def _reason_for(code: int) -> str:
    return "auth" if code in (401, 403) else "unavailable"


def post(
    url: str,
    body: bytes,
    headers: dict[str, str],
    *,
    content_type: str = "application/json",
    timeout: float = TIMEOUT,
    opener: Opener | None = None,
) -> Any:
    """POST ``body`` and return the parsed JSON reply."""
    check_endpoint(url)
    all_headers = {
        "User-Agent": f"pluginspector/{__version__}",
        "Accept": "application/json",
        "Content-Type": content_type,
        **headers,
    }
    req = urllib.request.Request(url, data=body, headers=all_headers, method="POST")  # noqa: S310 (check_endpoint above)
    where = host_of(url)
    try:
        with (opener or default_opener)(req, timeout) as resp:
            raw = resp.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise ProviderError(_reason_for(exc.code), f"{where} answered HTTP {exc.code}") from None  # type: ignore[arg-type]
    except TimeoutError:
        raise ProviderError("timeout", f"{where} did not answer within {timeout:.0f} s") from None
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, TimeoutError):
            raise ProviderError("timeout", f"{where} did not answer in time") from None
        raise ProviderError("unavailable", f"cannot reach {where}") from None
    if len(raw) > MAX_BYTES:
        raise ProviderError("invalid_reply", f"reply from {where} is over {MAX_BYTES} bytes")
    try:
        return json.loads(raw)
    except ValueError:
        raise ProviderError("invalid_reply", f"{where} did not answer with JSON") from None
