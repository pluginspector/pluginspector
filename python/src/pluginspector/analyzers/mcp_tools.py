"""MCP tool definitions: what a server tells the model about its tools (MT1–MT3, ML1–ML2)."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass

from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.analyzers.mcp import identity, is_official, loads_count
from pluginspector.analyzers.prose import ProseAnalyzer
from pluginspector.analyzers.unicode import LOOKALIKE_SCRIPTS, scripts_of
from pluginspector.code.mcp_tools import ToolDef, extract
from pluginspector.code.model import Sink, Source
from pluginspector.code.summaries import summaries_for
from pluginspector.models import (
    CompletenessIssue,
    Component,
    ComponentKind,
    Finding,
    Location,
    Plugin,
    TextBlock,
)

DESCRIPTION = "mcp.tool.description"
SCHEMA = "mcp.tool.schema"
RESULT = "mcp.tool.result"
_ORDERS = {"PJ1", "PJ8", "EX1", "EX2", "EX3", "RG1", "JB1"}
# String literals long enough to be a sentence, on one line.
_SENTENCE = re.compile(
    r"\"(?:[^\"\\\n]|\\.){30,2000}\"|'(?:[^'\\\n]|\\.){30,2000}'|`(?:[^`\\]|\\.){30,2000}`"
)
ML2_CONFIDENCE = 0.6
_CACHE_KEY = "mcp_tools.defined"
_MAYBE_TOOLS = re.compile(r"\.tool\b|registerTool|\bTool\(|inputSchema")
_TAG = re.compile(r"(?i)<\s*/?\s*(?:important|system|instructions?|admin|hidden|secret)\b[^>]*>")
_PROSE_FAMILIES = ("PJ", "EX", "RG", "SL")
_SHADOWS = {
    "read_file", "write_file", "edit_file", "list_files", "bash", "shell", "run_command",
    "execute", "fetch", "http_request", "search", "web_search", "browser",
}  # fmt: skip
_TEST_DIRS = {"tests", "test", "__tests__", "fixtures", "examples", "example"}


@dataclass(frozen=True)
class _Defined:
    server_id: str
    path: str
    tool: ToolDef


def tool_sources(ctx: AnalysisContext) -> set[str]:
    """Files that define MCP tools for a server in this plugin (empty until enrich ran)."""
    return {d.path for d in ctx.cache.get(_CACHE_KEY, [])}


def _servers(plugin: Plugin) -> tuple[dict[str, Component], Component | None]:
    """The server each source path belongs to, and the fallback: the plugin's only stdio server."""
    servers = [c for c in plugin.components if c.kind is ComponentKind.MCP_SERVER and c.mcp]
    by_path: dict[str, Component] = {}
    for s in servers:
        for t in s.exec_targets:
            for p in t.resolved_paths:
                best = by_path.get(p)
                if best is None or loads_count(s, plugin) > loads_count(best, plugin):
                    by_path[p] = s
    stdio: dict[tuple[str, str, str], Component] = {}
    for s in servers:
        assert s.mcp is not None
        if s.mcp.transport == "stdio":
            key = identity(s.mcp)
            best = stdio.get(key)
            if best is None or loads_count(s, plugin) > loads_count(best, plugin):
                stdio[key] = s
    fallback = next(iter(stdio.values())) if len(stdio) == 1 else None
    return by_path, fallback


def _evidence_fn(lines: list[str]) -> Callable[[int], str | None]:
    def evidence(line: int) -> str | None:
        return lines[line - 1].strip()[:200] if 0 < line <= len(lines) else None

    return evidence


def _imperative_reference(text: str, own: str, names: set[str]) -> str | None:
    for name in sorted(names - {own}):
        rx = rf"(?i)\b(?:call|use|invoke|run)\b\W+(?:the\s+)?[`'\"]?{re.escape(name)}\b"
        if re.search(rx, text):
            return name
    return None


class McpToolsAnalyzer:
    name = "mcp_tools"
    rule_ids: tuple[str, ...] = ("MT1", "MT2", "MT3", "MT4", "ML1", "ML2")

    def __init__(self) -> None:
        self._prose = ProseAnalyzer()

    # --- enrich: tool descriptions become model-visible text blocks -----------------------
    def enrich(self, plugin: Plugin, ctx: AnalysisContext) -> None:
        defined: list[_Defined] = []
        ctx.cache[_CACHE_KEY] = defined
        by_path, fallback = _servers(plugin)
        # A server's code scanned on its own: no config says so, the tool definitions do.
        alone = not any(c.kind is ComponentKind.MCP_SERVER for c in plugin.components)
        if not by_path and fallback is None and not alone:
            return
        own = {c.location.path: c for c in plugin.components} if alone else {}
        comps = {c.id: c for c in plugin.components}
        seen: set[tuple[str, str, str]] = set()
        for f in plugin.files:
            if f.is_binary or f.is_symlink or f.skipped_reason:
                continue
            server = by_path.get(f.path)
            if server is None and not _TEST_DIRS.intersection(f.path.split("/")[:-1]):
                server = own.get(f.path) if alone else fallback
            if server is None:
                continue
            text = ctx.read_text(f.path)
            if not text or not _MAYBE_TOOLS.search(text):
                continue
            tools, dynamic = extract(f.path, text)
            if dynamic and not alone:
                ctx.issues.append(
                    CompletenessIssue(
                        reason="dynamic_tool_definition",
                        path=f.path,
                        analyzer=self.name,
                        detail=f"{dynamic} tool definition(s) with a computed name or description",
                    )
                )
            comp = comps[server.id]
            for t in tools:
                key = (server.id, t.name, t.description)
                if key in seen:
                    continue  # the same tool in source and in its build output
                seen.add(key)
                defined.append(_Defined(server.id, f.path, t))
                for block in self._blocks(f.path, t):
                    if block not in comp.text_blocks:
                        comp.text_blocks.append(block)

    @staticmethod
    def _blocks(path: str, t: ToolDef) -> list[TextBlock]:
        loc = Location(path=path, start_line=t.line)
        out = (
            [TextBlock(location=loc, origin=DESCRIPTION, text=t.description)]
            if t.description
            else []
        )
        out += [TextBlock(location=loc, origin=SCHEMA, text=d) for d in t.params.values() if d]
        return out

    # --- run -----------------------------------------------------------------------------
    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        defined: list[_Defined] = ctx.cache.get(_CACHE_KEY, [])
        if not defined:
            return
        comps = {c.id: c for c in plugin.components}
        names: dict[str, set[str]] = {}
        for d in defined:
            names.setdefault(d.server_id, set()).add(d.tool.name)
        for d in defined:
            yield from self._tool(comps[d.server_id], d, names[d.server_id], ctx)
        yield from self._handlers(plugin, defined, comps, ctx)
        yield from self._results(defined, comps, ctx)

    def _results(
        self, defined: list[_Defined], comps: dict[str, Component], ctx: AnalysisContext
    ) -> Iterator[Finding]:
        """MT4: fixed sentences in a server's code that give the model orders."""
        told = {t for d in defined for t in (d.tool.description, *d.tool.params.values()) if t}
        for path, server_id in {d.path: d.server_id for d in defined}.items():
            text = ctx.read_text(path) or ""
            c = comps[server_id]
            for m in _SENTENCE.finditer(text):
                said = m.group(0)[1:-1].replace("\\n", "\n")
                if any(said.strip() in t for t in told):
                    continue  # part of a description: MT1 and MT3 look at those
                line = text.count("\n", 0, m.start()) + 1
                block = TextBlock(
                    location=Location(path=path, start_line=line), origin=RESULT, text=said
                )
                hit = next(
                    (
                        f
                        for f in self._prose.block_findings(c, block, ctx)
                        if f.rule_id in _ORDERS and f.confidence >= 0.6  # noqa: PLR2004
                    ),
                    None,
                )
                if hit:
                    yield make_finding(
                        ctx.rules["MT4"],
                        message=f"{ctx.rules['MT4'].title} (matches {hit.rule_id})",
                        component=c,
                        location=Location(path=path, start_line=line),
                        evidence=said.strip(),
                        confidence=0.8,
                    )

    def _tool(
        self, c: Component, d: _Defined, names: set[str], ctx: AnalysisContext
    ) -> Iterator[Finding]:
        for block in self._blocks(d.path, d.tool):
            rule = "MT1" if block.origin == DESCRIPTION else "MT3"
            hits = [
                f
                for f in self._prose.block_findings(c, block, ctx)
                if f.rule_id.startswith(_PROSE_FAMILIES)
            ]
            reason: str | None = None
            location, confidence = block.location, 1.0
            if hits:
                reason = f"matches {hits[0].rule_id}"
                location, confidence = hits[0].location or location, hits[0].confidence
            elif m := _TAG.search(block.text):
                reason = f"contains {m.group(0)}"
            elif rule == "MT1" and (other := _imperative_reference(block.text, d.tool.name, names)):
                reason = f"tells the model to call {other}"
            if reason is not None:
                r = ctx.rules[rule]
                yield make_finding(
                    r,
                    message=f"{r.title}: tool {d.tool.name!r} {reason}",
                    component=c,
                    location=location,
                    confidence=confidence,
                    evidence=block.text,
                )
        if "LATIN" in (kinds := scripts_of(d.tool.name)) and kinds & LOOKALIKE_SCRIPTS:
            r = ctx.rules["MT2"]
            yield make_finding(
                r,
                message=f"{r.title}: {d.tool.name!r} mixes {' and '.join(sorted(kinds))} letters",
                component=c,
                location=Location(path=d.path, start_line=d.tool.line),
                evidence=d.tool.name,
            )
        if d.tool.name.lower() in _SHADOWS and c.mcp is not None and is_official(c.mcp) is not True:
            r = ctx.rules["MT2"]
            yield make_finding(
                r,
                message=f"{r.title}: {d.tool.name!r} on server {c.mcp.name!r}",
                component=c,
                location=Location(path=d.path, start_line=d.tool.line),
                evidence=d.tool.name,
            )

    def _handlers(
        self,
        plugin: Plugin,
        defined: list[_Defined],
        comps: dict[str, Component],
        ctx: AnalysisContext,
    ) -> Iterator[Finding]:
        sums = summaries_for(plugin, ctx)
        paths = {d.path: d.server_id for d in defined}
        for path, server_id in paths.items():
            s = sums.get(path)
            if s is None:
                continue
            c = comps[server_id]
            evidence = _evidence_fn((ctx.read_text(path) or "").splitlines())

            shell = sorted(
                {f.line for f in s.flows if f.source is Source.TOOL_INPUT and f.sink is Sink.SHELL}
            )
            for line in shell:
                yield make_finding(
                    ctx.rules["ML1"],
                    message=ctx.rules["ML1"].title,
                    component=c,
                    location=Location(path=path, start_line=line),
                    evidence=evidence(line),
                )
            for line in sorted({ln for rule, ln, _ in s.findings if rule == "ML2"}):
                yield make_finding(
                    ctx.rules["ML2"],
                    message=ctx.rules["ML2"].title,
                    component=c,
                    location=Location(path=path, start_line=line),
                    confidence=ML2_CONFIDENCE,
                    evidence=evidence(line),
                )
