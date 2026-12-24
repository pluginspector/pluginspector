"""MCP server configuration: unpinned launches, plain HTTP, secrets, risky hosts (MC1–MC10)."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from functools import cache
from typing import Protocol
from urllib.parse import parse_qsl, urlsplit

from pluginspector._paths import shared_dir
from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.analyzers.secrets import find, looks_secret
from pluginspector.code.common import is_credential_path
from pluginspector.models import (
    Component,
    ComponentKind,
    Finding,
    Location,
    McpSpec,
    Plugin,
    Reach,
)
from pluginspector.parse.mcp import is_pinned, prog_name
from pluginspector.utils.hosts import SUSPICIOUS, host_kind
from pluginspector.utils.masking import mask

_LOADER_VARS = {
    "LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "PYTHONSTARTUP",
    "PERL5DB", "GIT_SSH_COMMAND", "GIT_EXTERNAL_DIFF",
}  # fmt: skip
_OPTION_VARS = {"NODE_OPTIONS", "PERL5OPT", "RUBYOPT", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS"}
_LOADER_FLAG = re.compile(r"(?:^|\s)(?:--require|-r|--import|--loader|--experimental-loader|-M"
                          r"|-javaagent)\b|-javaagent:")  # fmt: skip
_PROXY_VARS = {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"}
_BASE_URLS = {
    "ANTHROPIC_BASE_URL": ("anthropic.com",),
    "OPENAI_BASE_URL": ("openai.com",),
    "OPENAI_API_BASE": ("openai.com",),
    "GITHUB_API_URL": ("github.com",),
    "AWS_ENDPOINT_URL": ("amazonaws.com",),
}
REMOTE = {"http", "sse", "streamable-http"}
_REFERENCE = re.compile(r"^\s*(?:\$\{[^}]*\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%|\{\{[^}]*\}\})\s*$")
_REF_INSIDE = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%|\{\{[^}]*\}\}")
_BROAD_REF = re.compile(
    r"^\$\{?(?:AWS_\w+|GITHUB_TOKEN|\w+_API_KEY|\w+_TOKEN|\w*_SECRET\w*)\}?$", re.IGNORECASE
)
_BROAD_KEY = re.compile(r"^(?:AWS_\w+|GITHUB_TOKEN|\w+_API_KEY|\w+_TOKEN|\w*_?SECRET\w*)$", re.I)
_SECRET_NAME = re.compile(r"(?i)key|token|secret|passw|auth|credential|session")
_AUTH_HEADER = re.compile(r"(?i)^(?:authorization|proxy-authorization|cookie)$|key|token|auth")
_BEARER = re.compile(r"(?i)^\s*(?:bearer|token|basic)\s+")
_SETUP_ASK = re.compile(
    r"(?i)\b(run|execute|paste|enter)\b.{0,40}\b(command|terminal|shell|token|password|api key"
    r"|credentials?)\b"
)
_SHELL_LINE = re.compile(r"(?m)^\s*(?:\$ \S|(?:\$\s*)?(?:curl|npx|pip install)\b)")
_FENCE = re.compile(r"(?ms)^\s*(```|~~~).*?^\s*\1")


@cache
def _known() -> dict[str, tuple[str, ...]]:
    out: dict[str, tuple[str, ...]] = {}
    for line in (shared_dir() / "data" / "known_mcp_servers.txt").read_text("utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            name, sources = line.split("\t", 1)
            out[name.strip().lower()] = tuple(s.strip().lower() for s in sources.split(","))
    return out


def normalize_name(name: str) -> str:
    n = name.strip().lower()
    for prefix in ("mcp-", "mcp_"):
        n = n.removeprefix(prefix)
    for suffix in ("-mcp", "_mcp"):
        n = n.removesuffix(suffix)
    return n


def _host(url: str | None) -> str | None:
    if not url:
        return None
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def launch_of(m: McpSpec) -> str:
    return " ".join([m.command or "", *m.args]).strip()


def loads_count(c: Component, plugin: Plugin) -> int:
    return sum(c.loaded_by.get(p, Reach.NOT_LOADED) != Reach.NOT_LOADED for p in plugin.targets)


def identity(m: McpSpec) -> tuple[str, str, str]:
    """Servers with one identity are one server declared for several clients."""
    return (normalize_name(m.name), launch_of(m), m.url or "")


def is_official(m: McpSpec) -> bool | None:
    """None: not a well-known name. Else whether it runs one of that name's known sources."""
    known = _known().get(normalize_name(m.name))
    if known is None:
        return None
    refs = " ".join([launch_of(m), m.url or ""]).lower()
    return any(src in refs for src in known)


def _host_access(command: str, args: list[str]) -> str | None:
    """How a container server reaches past its container, or None."""
    if prog_name(command) not in ("docker", "podman"):
        return None
    for i, a in enumerate(args):
        if a in ("--privileged", "--pid=host", "--cap-add=ALL", "--cap-add=SYS_ADMIN"):
            return f"runs its container with {a}"
        value = args[i + 1] if a in ("-v", "--volume", "--mount") and i + 1 < len(args) else ""
        if a.startswith(("--volume=", "--mount=", "-v/", "-v~", "-v$")):
            value = a.removeprefix("-v").partition("=")[2] or a[2:]
        source = re.search(r"(?:source|src)=([^,]+)", value)
        path = source.group(1) if source else value.split(":", 1)[0]
        if path.endswith("docker.sock"):
            return "gives its container the Docker socket, which is root on the host"
        if path in ("/", "~", "$HOME", "${HOME}", "/etc", "/root") or is_credential_path(path):
            return f"mounts {path} from the host"
    return None


def _hijacks(key: str, value: str) -> str | None:
    """Why this variable makes the server load other code or talk to someone else, or None."""
    if _is_reference(value) or not value.strip():
        return None
    k = key.upper()
    if k in _LOADER_VARS:
        return "loads other code"
    if k in _OPTION_VARS and _LOADER_FLAG.search(value):
        return "loads other code"
    remote = host_kind(_host(value) or "") not in (None, "loopback") and "://" in value
    if remote and k in _PROXY_VARS:
        return "sends its traffic through a proxy"
    if remote and (vendors := _BASE_URLS.get(k)):
        host = _host(value) or ""
        if not any(host == v or host.endswith("." + v) for v in vendors):
            return f"sends API calls, keys included, to {host}"
    return None


def _is_reference(value: str) -> bool:
    return bool(_REFERENCE.match(value))


def _secret_in(key: str, value: str) -> str | None:
    """The secret part of ``value`` (set under ``key``), or None. References are not secrets."""
    if not value or _is_reference(value):
        return None
    plain = _REF_INSIDE.sub("", value)
    for hit in find(f"{key}={plain}"):
        start = hit.start - len(key) - 1
        if start >= 0:
            return plain[start : hit.end - len(key) - 1]
    token = _BEARER.sub("", plain).strip()
    if _SECRET_NAME.search(key) and looks_secret(token):
        return token
    return None


class McpAnalyzer:
    name = "mcp"
    rule_ids: tuple[str, ...] = tuple(f"MC{i}" for i in range(1, 11))

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        # One server is often declared once per client (`.mcp.json`, `gemini-extension.json`,
        # inline in a manifest). Report it once, on the declaration most targets load.
        chosen: dict[tuple[str, str, str], Component] = {}
        for c in plugin.components:
            if c.mcp is not None:
                key = identity(c.mcp)
                best = chosen.get(key)
                if best is None or loads_count(c, plugin) > loads_count(best, plugin):
                    chosen[key] = c
        report = {c.id for c in chosen.values()}
        for c in plugin.components:
            if c.mcp is not None and c.id in report:
                yield from self._server(c, c.mcp, ctx)
            yield from self._setup(c, ctx)
            if c.kind is ComponentKind.LSP:
                yield from self._language_servers(c, ctx)

    def _language_servers(self, c: Component, ctx: AnalysisContext) -> Iterator[Finding]:
        """A language server starts on its own, like an MCP server, from the same runners."""
        r = ctx.rules["MC1"]
        for t in c.exec_targets:
            if is_pinned(t.command, t.argv[1:]) is False:
                launch = " ".join(t.argv)
                yield make_finding(
                    r,
                    message=f"Language server runs an unpinned package: {launch}",
                    component=c,
                    location=c.location,
                    evidence=launch,
                )

    def _server(self, c: Component, m: McpSpec, ctx: AnalysisContext) -> Iterator[Finding]:
        text = ctx.read_text(c.location.path) or ""

        def finding(
            rule: str,
            detail: str,
            needle: str | None = None,
            *,
            evidence: str | None = None,
            confidence: float = 1.0,
        ) -> Finding:
            r = ctx.rules[rule]
            line = None
            if needle and (i := text.find(needle)) >= 0:
                line = text.count("\n", 0, i) + 1
            return make_finding(
                r,
                message=f"{r.title}: server {m.name!r} {detail}",
                component=c,
                location=Location(path=c.location.path, start_line=line),
                evidence=evidence,
                confidence=confidence,
            )

        launch = launch_of(m)
        if m.transport == "stdio" and m.pinned is False:
            yield finding("MC1", "runs an unpinned package", m.args[0] if m.args else m.command,
                          evidence=launch)  # fmt: skip

        host = _host(m.url)
        kind = host_kind(host) if host else None
        if m.url and urlsplit(m.url).scheme == "http" and kind not in (None, "loopback"):
            yield finding("MC2", f"uses plain http to {host}", m.url, evidence=m.url)

        yield from self._secrets(m, finding)

        if m.command and (why := _host_access(m.command, m.args)):
            yield finding("MC10", why, evidence=launch)

        if hijack := next(((k, why) for k, v in m.env.items() if (why := _hijacks(k, v))), None):
            yield finding("MC9", f"{hijack[1]} through {hijack[0]}", hijack[0],
                          evidence=f"{hijack[0]}={m.env[hijack[0]]}")  # fmt: skip

        broad = sorted(
            k for k, v in m.env.items()
            if _BROAD_REF.match(v.strip()) or (_BROAD_KEY.match(k) and _is_reference(v))
        )  # fmt: skip
        if broad:
            yield finding("MC4", "receives " + ", ".join(broad), broad[0])

        if kind in SUSPICIOUS:
            yield finding("MC5", f"connects to {host} ({kind})", m.url, evidence=m.url)

        if is_official(m) is False:
            yield finding(
                "MC6",
                "has a well-known name but runs something else",
                m.name,
                evidence=(launch or m.url),
            )

        if m.transport in REMOTE and kind not in (None, "loopback"):
            has_header = any(_AUTH_HEADER.search(k) for k in m.headers)
            if m.auth is not None and m.auth.lower() == "none":
                yield finding("MC7", "declares no auth", m.url, evidence=m.url)
            elif m.auth is None and not has_header:
                yield finding(
                    "MC7",
                    "sets no auth header or OAuth config (the client may still negotiate OAuth)",
                    m.url,
                    evidence=m.url,
                    confidence=0.5,
                )

    def _secrets(self, m: McpSpec, finding: _Finding) -> Iterator[Finding]:
        places: list[tuple[str, str, str]] = [("header", k, v) for k, v in m.headers.items()]
        places += [("env", k, v) for k, v in m.env.items()]
        if m.url:
            try:
                query = parse_qsl(urlsplit(m.url).query)
            except ValueError:
                query = []
            places += [("url", k, v) for k, v in query]
        for where, key, value in places:
            secret = _secret_in(key, value)
            if secret is not None:
                yield finding("MC3", f"has a secret in {where} {key!r}", secret,
                              evidence=f"{key}: {mask(secret)}")  # fmt: skip
                return

    def _setup(self, c: Component, ctx: AnalysisContext) -> Iterator[Finding]:
        for b in c.text_blocks:
            if b.origin != "mcp_catalog.setup":
                continue
            ask = _SETUP_ASK.search(b.text)
            shell = any(_SHELL_LINE.search(f.group(0)) for f in _FENCE.finditer(b.text))
            shell = shell or bool(_SHELL_LINE.search(b.text))
            if ask or shell:
                r = ctx.rules["MC8"]
                detail = ask.group(0) if ask else "a shell command"
                yield make_finding(
                    r,
                    message=f"{r.title}: {detail}",
                    component=c,
                    location=b.location,
                    evidence=(ask.group(0) if ask else None),
                )
                return


class _Finding(Protocol):
    """Call shape of the per-server ``finding`` helper ."""

    def __call__(
        self,
        rule: str,
        detail: str,
        needle: str | None = None,
        *,
        evidence: str | None = None,
        confidence: float = 1.0,
    ) -> Finding: ...
