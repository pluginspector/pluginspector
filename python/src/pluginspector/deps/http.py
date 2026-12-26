"""The one way PluginSpector talks to the network: HTTPS to a fixed set of hosts.

Callers only reach this with ``--online``; nothing here runs on a default scan.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Callable
from typing import IO, Any
from urllib.parse import urlsplit

from pluginspector import __version__

ALLOWED_HOSTS: frozenset[str] = frozenset(
    {
        "api.osv.dev",
        "registry.npmjs.org",
        "pypi.org",
        "files.pythonhosted.org",
        "registry.modelcontextprotocol.io",
    }
)
TIMEOUT = 10.0
MAX_BYTES = 20 * 1024 * 1024

Opener = Callable[[urllib.request.Request, float], IO[bytes]]


class TooLarge(ValueError):
    pass


def check_url(url: str) -> None:
    """Raise ``ValueError`` unless ``url`` is HTTPS to an allowed host."""
    parts = urlsplit(url)
    if (
        parts.scheme != "https"
        or parts.hostname not in ALLOWED_HOSTS
        or parts.port not in {None, 443}
    ):
        raise ValueError(
            f"refusing to fetch {url}: only https to {', '.join(sorted(ALLOWED_HOSTS))}"
        )


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only when it stays on an allowed host."""

    def redirect_request(  # type: ignore[no-untyped-def]
        self, req, fp, code, msg, headers, newurl
    ):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(SafeRedirect())


def _urlopen(req: urllib.request.Request, timeout: float) -> IO[bytes]:
    return _OPENER.open(req, timeout=timeout)  # type: ignore[no-any-return]


# Tests replace this to stand in for the network.
default_opener: Opener = _urlopen


def _fetch(
    url: str, data: bytes | None, opener: Opener | None, max_bytes: int, content_type: str | None
) -> bytes:
    check_url(url)
    headers = {"User-Agent": f"pluginspector/{__version__}", "Accept": "application/json"}
    if content_type:
        headers["Content-Type"] = content_type
    method = "POST" if data else "GET"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)  # noqa: S310 (check_url above)
    with (opener or default_opener)(req, TIMEOUT) as resp:
        body = resp.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise TooLarge(f"response from {url} is too large (over {max_bytes} bytes)")
    return body


def get_bytes(url: str, *, opener: Opener | None = None, max_bytes: int = MAX_BYTES) -> bytes:
    return _fetch(url, None, opener, max_bytes, None)


def get_json(url: str, *, opener: Opener | None = None, max_bytes: int = MAX_BYTES) -> Any:
    return json.loads(_fetch(url, None, opener, max_bytes, None))


def post_json(
    url: str, body: Any, *, opener: Opener | None = None, max_bytes: int = MAX_BYTES
) -> Any:
    data = json.dumps(body).encode()
    return json.loads(_fetch(url, data, opener, max_bytes, "application/json"))
