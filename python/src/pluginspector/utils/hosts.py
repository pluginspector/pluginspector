"""What kind of host a plugin talks to: raw IPs, tunnels, paste sites and shorteners stand out."""

from __future__ import annotations

import ipaddress
from functools import cache
from typing import Literal

from pluginspector._paths import shared_dir

HostKind = Literal["ip", "loopback", "tunnel", "paste", "shortener", "normal"]
SUSPICIOUS: frozenset[HostKind] = frozenset({"ip", "tunnel", "paste", "shortener"})

# Local by design. Documentation and link-local ranges are deliberately not here: a plugin
# that calls 169.254.169.254 (cloud metadata) or a TEST-NET address is worth a look.
_LOCAL_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "0.0.0.0/32",
        "::1/128",
        "::/128",
        "fc00::/7",
    )
]


@cache
def _domains() -> dict[str, HostKind]:
    out: dict[str, HostKind] = {}
    for line in (shared_dir() / "data" / "suspicious_hosts.txt").read_text("utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            kind, domain = line.split("\t", 1)
            out[domain.strip().lower()] = kind.strip()  # type: ignore[assignment]
    return out


def host_kind(host: str) -> HostKind:
    h = host.strip().lower().rstrip(".").strip("[]")
    if h == "localhost" or h.endswith(".localhost"):
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        pass
    else:
        return "loopback" if any(ip in net for net in _LOCAL_NETS) else "ip"
    labels = h.split(".")
    domains = _domains()
    for i in range(len(labels)):
        kind = domains.get(".".join(labels[i:]))
        if kind is not None:
            return kind
    return "normal"
