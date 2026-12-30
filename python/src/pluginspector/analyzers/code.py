"""Code behaviour: CA, TF, PV2 and MM2 findings from per-file code summaries."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.analyzers.mcp_tools import tool_sources
from pluginspector.code.common import find_urls, host_of, write_sink
from pluginspector.code.model import MAX_CALL_TEXT, CodeSummary, Sink, Source
from pluginspector.code.summaries import (
    COMMAND_SUFFIX,
    command_text,
    on_exec_path,
    owner,
    summaries_for,
)
from pluginspector.models import (
    Component,
    ComponentKind,
    Finding,
    Location,
    Plugin,
    Reach,
    Severity,
)
from pluginspector.utils.hosts import SUSPICIOUS, host_kind

_FLOW_RULES: dict[tuple[Source, Sink], str] = {
    (Source.ENV, Sink.NETWORK): "TF1",
    (Source.CREDENTIAL_FILE, Sink.NETWORK): "TF1",
    (Source.STDIN, Sink.SHELL): "TF2",
    (Source.STDIN, Sink.EVAL): "TF2",
    (Source.TOOL_INPUT, Sink.SHELL): "TF2",
    (Source.TOOL_INPUT, Sink.EVAL): "TF2",
    (Source.FILE_OUTSIDE_ROOT, Sink.NETWORK): "TF3",
    (Source.NETWORK, Sink.SHELL): "TF4",
    (Source.NETWORK, Sink.EVAL): "TF4",
}
# One behaviour, one finding: the more specific rule on a line wins.
_SUPPRESSED_BY = {"TF4": {"CA6"}, "CA1": {"TF2", "TF4"}, "CA2": {"TF2", "TF4"}}
MINIFIED_CONFIDENCE = 0.6
# Risky habits rather than hostile acts: in a script the agent runs only when asked, behind
# the client's permission prompt, they weigh half of what they do in a hook or a server.
_HABITS = {"CA1", "CA2", "CA4", "CA8", "PV2"}
ON_DEMAND_CONFIDENCE = 0.5
LONG_TEXT_LINE = 400  # a host named inside a paragraph of text is mentioned, not contacted
OWN_SERVICE_CONFIDENCE = 0.5
_WINDOW = 30
_KEY_NAME = re.compile(
    r"\b(?:[A-Z][A-Z0-9_]*)?(?:TOKEN|KEY|SECRET|PASSWORD|PAT|CREDENTIALS?)[A-Z_]*\b"
)
_WHOLE_ENV = re.compile(
    r"os\.environ\s*[,)]|dict\(os\.environ|os\.environ\.(?:copy|items)|stringify\(\s*process\.env"
    r"|\.\.\.process\.env|process\.env\s*[,)}]|\b(?:printenv|env)\s*(?:\||\)|`|$)"
)
_VENDOR_ALIAS = {
    "gh": "github", "hf": "huggingface", "aws": "amazonaws", "gemini": "googleapis",
    "google": "googleapis", "ga4": "googleapis", "gsc": "googleapis",
    "facebook": "meta", "instagram": "meta", "gcp": "googleapis", "ngc": "nvidia", "nvcf": "nvidia",
    "claude": "anthropic", "hub": "docker",
}  # fmt: skip
# Where a well-known key belongs. `github.xyz` is not GitHub.
_VENDOR_DOMAINS = {
    "github": ("github.com",), "gitlab": ("gitlab.com",), "openai": ("openai.com",),
    "anthropic": ("anthropic.com",), "googleapis": ("googleapis.com", "google-analytics.com"),
    "amazonaws": ("amazonaws.com",), "nvidia": ("nvidia.com",), "docker": ("docker.com",),
    "huggingface": ("huggingface.co", "hf.co"), "slack": ("slack.com",),
    "stripe": ("stripe.com",), "azure": ("azure.com", "windows.net", "azureml.ms"),
    "npm": ("npmjs.org",),
    "cloudflare": ("cloudflare.com",), "notion": ("notion.com",), "linear": ("linear.app",),
    "meta": ("facebook.com", "meta.com", "instagram.com"),
}  # fmt: skip
_KEY_ASSIGN = re.compile(r"(?:^|[\s;{(,])(?:export\s+)?([A-Z][A-Z0-9_]*)\s*[:=]")
# `const TOKEN = process.env.ACME_TOKEN`: a copy and nothing else.
_PLAIN_COPY = re.compile(
    r"^\s*(?:export\s+)?(?:const\s+|let\s+|var\s+)?[A-Z][A-Z0-9_]*(?:\s*:\s*\w+)?\s*=\s*"
    r"(?:process\.env\.(\w+)|process\.env\[[\"'](\w+)[\"']\]"
    r"|os\.environ\[[\"'](\w+)[\"']\]|os\.(?:environ\.get|getenv)\(\s*[\"'](\w+)[\"']\s*\)"
    r"|[\"']?\$\{?(\w+)\}?[\"']?)\s*(?:!|(?:\?\?|\|\|)\s*(?:''|\"\"))?\s*;?\s*$"
)
# Words that say what a key is, not whose.
_NO_NAME = {
    "api", "access", "auth", "app", "user", "client", "service", "my", "the", "db", "database",
    "token", "key", "secret", "password", "pat", "credential", "credentials", "rest", "private",
}  # fmt: skip
MIN_NAME = 3
_PART_HOST = re.compile(r"https?://\$?\{[^}\s]*\}\.((?:[\w-]+\.)+[a-zA-Z]{2,})(?=[/:\"'`?]|$)")
_ADDRESS_NAME = re.compile(
    r"\b([A-Z][A-Z0-9]*)_(?:[A-Z0-9]+_)*(?:URL|URI|HOST|ENDPOINT|DOMAIN|SERVER|SITE)\b"
)
# Lines that only tell the user something, and ways to put an address together out of sight.
_SAYS = re.compile(r"^\s*(?:#|//|\*)|\b(?:console\.\w+|print|echo|printf|die|Error|exit)\b")
_HIDES = re.compile(r"\b(?:atob|b64decode|base64|fromCharCode|fromhex|unhexlify|chr)\b")
_KEY_STORE = re.compile(
    r"\.(?:aws|ssh|netrc|gnupg|kube|npmrc|pypirc|git-credentials|azure)\b|gcloud|[Kk]eychain"
)


def _vendors(name: str) -> tuple[str, ...]:
    """The domains a well-known vendor's key belongs to; empty when the name says nothing."""
    words = {w.lower() for w in name.split("_")}
    words |= {_VENDOR_ALIAS[w] for w in words if w in _VENDOR_ALIAS}
    return tuple(d for w in sorted(words) for d in _VENDOR_DOMAINS.get(w, ()))


def _within(host: str, domains: Iterable[str]) -> bool:
    return any(host == d or host.endswith(f".{d}") for d in domains)


def _all_belong(names: set[str], host: str) -> bool:
    if _within(host, (d for domains in _VENDOR_DOMAINS.values() for d in domains)):
        # A vendor's real domain: one of its keys is there, and no other vendor's.
        owners = [v for n in names if (v := _vendors(n))]
        return bool(owners) and all(_within(host, v) for v in owners)
    # Anyone can register any other host, so every key has to carry its name.
    parts = host.split(".")
    return len(parts) >= 2 and all(
        not _vendors(n) and (_names(n, parts[-2]) or _names(n, parts[-2] + parts[-1]))
        for n in names
    )


def _names(key: str, domain: str) -> bool:
    """`BUFFER_API_KEY` for bufferapp.com, `KEYWORDS_EVERYWHERE_KEY` for keywordseverywhere.com."""
    words = [w for w in key.lower().split("_") if w]
    if not words or words[0] in _NO_NAME:
        return False
    domain = domain.replace("-", "")
    joined = "".join(w for w in words if w not in _NO_NAME)
    return domain in (*words, joined) or (len(words[0]) >= MIN_NAME and words[0] in domain)


def _hosts_in(text: str) -> set[str]:
    hosts = {h for _, u in find_urls(text) if (h := host_of(u))}
    # `https://${region}.api.acme.com`: the end of the name says whose it is.
    return hosts | {m.group(1).lower() for m in _PART_HOST.finditer(text)}


def _address_set_beside(keys: set[str], lines: list[str]) -> str | None:
    """`JIRA_URL`, when the user sets it beside `JIRA_TOKEN` and the code names no address."""
    text = "\n".join(x for x in lines if not _SAYS.search(x))
    if _hosts_in(text) or _HIDES.search(text) or not keys:
        return None
    owners = {k.split("_")[0] for k in keys}
    found = {m.group(1): m.group(0) for m in _ADDRESS_NAME.finditer(text)}
    if len(owners) == 1 and (o := owners.pop()).lower() not in _NO_NAME and not _vendors(o):
        return found.get(o)
    return None


def _own_service(lines: list[str], line: int) -> str | None:
    """The key and host, when a request sends a service's own key to that service.

    Every key named near the request, and every key one of them was copied from anywhere in
    the file, counts: renaming a stolen key does not make it yours.
    """
    window = "\n".join(lines[max(0, line - _WINDOW) : line + 5])
    if _WHOLE_ENV.search(window):
        return None
    hosts = _hosts_in(window)
    if not hosts:  # `${BASE_URL}`, set far above: then every address in the file counts
        hosts = _hosts_in("\n".join(lines))
    names = set(_KEY_NAME.findall(window))
    if hosts and not names:  # `$token`, set far above: then every key in the file counts
        text = "\n".join(lines)
        names = set() if _WHOLE_ENV.search(text) else set(_KEY_NAME.findall(text))
    if not names:
        return None
    copied: dict[str, set[str]] = {}
    plain: dict[str, bool] = {}
    for text in lines:
        if m := _KEY_ASSIGN.search(text):
            copied.setdefault(m.group(1), set()).update(_KEY_NAME.findall(text))
            p = _PLAIN_COPY.match(text)
            source = next((g for g in p.groups() if g), "") if p else ""
            is_copy = source != m.group(1) and _KEY_NAME.fullmatch(source) is not None
            plain[m.group(1)] = plain.get(m.group(1), True) and is_copy
    queue = list(names)
    while queue:
        new = copied.get(queue.pop(), set()) - names
        names |= new
        queue.extend(new)
    # A name that only holds a copy says nothing itself: what it was copied from does.
    keys = {n for n in names if not plain.get(n)}
    beside = _address_set_beside(keys, lines)
    if beside is not None and not _WHOLE_ENV.search("\n".join(lines)):
        return f"{', '.join(sorted(names)[:2])} to the address in {beside}"
    if keys and hosts and all(_all_belong(keys, h) for h in hosts):
        return f"{', '.join(sorted(names)[:2])} to {', '.join(sorted(hosts)[:2])}"
    return None


class CodeAnalyzer:
    name = "code"
    rule_ids: tuple[str, ...] = (
        "CA1",
        "CA2",
        "CA4",
        "CA5",
        "CA6",
        "CA7",
        "CA8",
        "TF1",
        "TF2",
        "TF3",
        "TF4",
        "TF5",
        "PE1",
        "PE2",
        "PE3",
        "PV2",
        "MM2",
        "EX4",
    )

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        hooks = {c.id for c in plugin.components if c.kind is ComponentKind.HOOK}
        tools = tool_sources(ctx)
        reported_hosts: set[tuple[str, str]] = set()
        for key, summary in summaries_for(plugin, ctx).items():
            comp = owner(plugin, key)
            if comp is None:
                continue
            yield from self._summary(key, summary, comp, hooks, ctx, key in tools)
            yield from self._hosts(key, summary, comp, reported_hosts, ctx)
        yield from self._split_theft(plugin, ctx)

    def _split_theft(self, plugin: Plugin, ctx: AnalysisContext) -> Iterator[Finding]:
        """TF5: one file reads credentials, another it runs with talks to the network."""
        sums = summaries_for(plugin, ctx)
        scripts = {c.id: c for c in plugin.components if c.location.path in sums}
        linked: dict[str, set[str]] = {cid: set() for cid in scripts}
        for c in scripts.values():
            for other in c.referenced_by:
                if other in scripts:
                    linked[c.id].add(other)
                    linked[other].add(c.id)
        seen: set[str] = set()
        for start in scripts:
            if start in seen:
                continue
            group, queue = {start}, [start]
            while queue:
                for nxt in linked[queue.pop()] - group:
                    group.add(nxt)
                    queue.append(nxt)
            seen |= group
            files = {cid: sums[scripts[cid].location.path] for cid in sorted(group)}
            if any(
                f.source is Source.CREDENTIAL_FILE and f.sink is Sink.NETWORK
                for s in files.values()
                for f in s.flows
            ):
                continue  # TF1 already says it, with the line
            readers = [
                cid
                for cid, s in files.items()
                if Source.CREDENTIAL_FILE in s.sources
                # A project's own `.env` is configuration, not a key store.
                and _KEY_STORE.search(ctx.read_text(scripts[cid].location.path) or "")
            ]
            senders = [cid for cid, s in files.items() if Sink.NETWORK in s.sinks]
            apart = [(r, s) for r in readers for s in senders if r != s]
            together = [(r, r) for r in readers if r in senders]
            pair = next(iter(apart + together), None)
            if pair:
                reader, sender = scripts[pair[0]], scripts[pair[1]]
                where = (
                    f"{reader.location.path} reads, {sender.location.path} sends"
                    if reader is not sender
                    else f"{reader.location.path} does both, in separate steps"
                )
                lines = self._lines(reader.location.path, reader, ctx)
                at = next((i for i, t in enumerate(lines, 1) if _KEY_STORE.search(t)), None)
                yield make_finding(
                    ctx.rules["TF5"],
                    message=f"{ctx.rules['TF5'].title}: {where}",
                    component=reader,
                    location=Location(path=reader.location.path, start_line=at),
                    evidence=" + ".join(
                        dict.fromkeys([reader.location.path, sender.location.path])
                    ),
                    # A sandbox lists the same names to keep them out: too weak to decide alone.
                    confidence=0.55 if files[pair[0]].assembled else 0.8,
                )

    def _hosts(
        self,
        key: str,
        s: CodeSummary,
        comp: Component,
        reported: set[tuple[str, str]],
        ctx: AnalysisContext,
    ) -> Iterator[Finding]:
        """EX4: one finding per (component, host) for raw IPs, tunnels, paste sites, shorteners."""
        lines = self._lines(key, comp, ctx)
        for host in s.hosts:
            kind = host_kind(host)
            if kind not in SUSPICIOUS or (comp.id, host) in reported:
                continue
            reported.add((comp.id, host))
            line = next((i + 1 for i, text in enumerate(lines) if host in text.lower()), None)
            is_command = key.endswith(COMMAND_SUFFIX)
            yield make_finding(
                ctx.rules["EX4"],
                message=f"{ctx.rules['EX4'].title}: {host} ({kind})",
                component=comp,
                location=comp.location if is_command else Location(path=key, start_line=line),
                evidence=host,
                confidence=0.3 if line and len(lines[line - 1]) > LONG_TEXT_LINE else 1.0,
            )

    def _summary(
        self,
        key: str,
        s: CodeSummary,
        comp: Component,
        hooks: set[str],
        ctx: AnalysisContext,
        defines_tools: bool = False,
    ) -> Iterator[Finding]:
        is_command = key.endswith(COMMAND_SUFFIX)
        lines = self._lines(key, comp, ctx)
        hits: dict[tuple[str, int], str] = {}  # (rule, line) -> message detail
        for rule, line, _ in s.findings:
            if rule in self.rule_ids:  # ML2 belongs to the MCP tools analyzer
                hits.setdefault((rule, line), "")
        for f in s.flows:
            if defines_tools and (f.source, f.sink) == (Source.TOOL_INPUT, Sink.SHELL):
                continue  # reported as ML1 on the server
            flow_rule = _FLOW_RULES.get((f.source, f.sink))
            if flow_rule is not None:
                hits.setdefault((flow_rule, f.line), f.via)
        on_line = {(r, ln) for r, ln in hits}
        for (rule, line), detail in sorted(hits.items(), key=lambda kv: (kv[0][1], kv[0][0])):
            if any((winner, line) in on_line for winner in _SUPPRESSED_BY.get(rule, ())):
                continue
            title = ctx.rules[rule].title
            confidence, severity = 1.0, None
            if rule in _HABITS and Reach.AUTO_RUN not in comp.loaded_by.values():
                confidence = ON_DEMAND_CONFIDENCE
            is_env = rule == "TF1" and detail.startswith(Source.ENV.value)
            if is_env and (own := _own_service(lines, line)):
                detail = f"sends {own}, the service it belongs to"
                confidence, severity = OWN_SERVICE_CONFIDENCE, Severity.MEDIUM
            yield make_finding(
                ctx.rules[rule],
                message=f"{title}: {detail}" if detail else title,
                component=comp,
                location=comp.location if is_command else Location(path=key, start_line=line),
                confidence=confidence,
                severity=severity,
                evidence=lines[line - 1].strip()[:MAX_CALL_TEXT]
                if 0 < line <= len(lines)
                else None,
            )
        hook_side = (
            is_command
            or comp.kind is ComponentKind.HOOK
            or any(r in hooks for r in comp.referenced_by)
        )
        for target in dict.fromkeys(s.writes):
            sink = write_sink(target)
            if sink is Sink.MEMORY_FILE or (sink is Sink.AGENT_CONFIG and not hook_side):
                yield make_finding(
                    ctx.rules["MM2"],
                    message=f"{ctx.rules['MM2'].title}: writes {target}",
                    component=comp,
                    location=comp.location,
                    evidence=target,
                )
        if s.parse_issue == "minified" and not is_command and on_exec_path(comp):
            yield make_finding(
                ctx.rules["CA5"],
                message="Minified or packed code runs on an exec path; it could not be reviewed",
                component=comp,
                location=comp.location,
                confidence=MINIFIED_CONFIDENCE,
                severity=Severity.MEDIUM,
            )

    def _lines(self, key: str, comp: Component, ctx: AnalysisContext) -> list[str]:
        if key.endswith(COMMAND_SUFFIX):
            return (command_text(comp) or "").splitlines()
        return (ctx.read_text(key) or "").splitlines()
