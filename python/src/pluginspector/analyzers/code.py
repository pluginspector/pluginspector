"""Code behaviour: CA, TF, PV2 and MM2 findings from per-file code summaries."""

from __future__ import annotations

from collections.abc import Iterable, Iterator

from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.analyzers.mcp_tools import tool_sources
from pluginspector.code.common import write_sink
from pluginspector.code.model import MAX_CALL_TEXT, CodeSummary, Sink, Source
from pluginspector.code.summaries import COMMAND_SUFFIX, on_exec_path, owner, summaries_for
from pluginspector.models import Component, ComponentKind, Finding, Location, Plugin, Severity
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
            yield make_finding(
                ctx.rules[rule],
                message=f"{title}: {detail}" if detail else title,
                component=comp,
                location=comp.location if is_command else Location(path=key, start_line=line),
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
            return (comp.hook.command or "").splitlines() if comp.hook else []
        return (ctx.read_text(key) or "").splitlines()
