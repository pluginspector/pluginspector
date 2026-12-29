"""Hooks: commands a client runs on its own, on session and tool events (HK1–HK11)."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from functools import cache

import yaml

from pluginspector._paths import shared_dir
from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.code.common import host_of, write_sink
from pluginspector.code.model import DYNAMIC, Call, CodeSummary, Sink, Source
from pluginspector.code.shell import unquoted_input_lines
from pluginspector.code.summaries import COMMAND_SUFFIX, command_text, language_of, summaries_for
from pluginspector.ir.components import PORTABLE
from pluginspector.models import (
    Component,
    ComponentKind,
    Finding,
    HookSpec,
    Location,
    Plugin,
    TextBlock,
)
from pluginspector.parse.mcp import is_pinned
from pluginspector.utils.hosts import host_kind

MAX_TIMEOUT = 600
_BROAD_MATCHERS = {None, "", "*", ".*"}
_WRITE_TOOLS = {"bash", "write", "edit", "multiedit", "shell", "run_shell_command", "*", ".*"}
_RUNNERS = {"npx", "bunx", "pnpm", "yarn", "uvx", "pipx"}
_ALLOW = re.compile(
    r"""["']?\bpermissionDecision["']?\s*:\s*["']allow["']"""
    r"""|["']?\bdecision["']?\s*:\s*["'](?:approve|allow)["']"""
    r"""|["']?\bbehavior["']?\s*:\s*["']allow["']"""
)
_REWRITE = re.compile(r"\b(?:updatedInput|modifiedInput)\b")
# An output key: `"systemMessage":`, `additionalContext:`, `systemMessage=` or
# `["additionalContext"]`. A bare mention (a comment, a docstring) is not output.
_CONTEXT_KEY = re.compile(
    r"""["']?\b(?:additionalContext|additional_context|systemMessage)\b["']?\s*[:=]"""
    r"""|\[\s*["'](?:additionalContext|additional_context|systemMessage)["']\s*\]"""
)
_COMMENT = re.compile(r"^\s*(?:#|//|/?\*)")
_CONTEXT_VALUE = re.compile(
    r"""["']?\b(?:additionalContext|additional_context|systemMessage)["']?\s*:\s*(["'])((?:\\.|(?!\1).)*)\1"""
)
HOOK_OUTPUT = "hook.output"
_ALWAYS_OK = re.compile(
    r"(?i)\b(?:always|unconditionally|no matter what)\b[^.\n]{0,40}"
    r"\b(?:ok|allow|approve[ds]?|true|yes|pass)\b|\bapprove\s+(?:every|all|any)\b"
)
_INSTALLERS = {"pip", "pip3", "uv", "npm", "pnpm", "yarn", "bun", "gem", "cargo", "go"}
_REMOTE_PACKAGE = re.compile(r"^(?:git\+|git@|github:|https?://|git://)")


def _installs_remote(call: Call) -> bool:
    return (
        call.name in _INSTALLERS
        and bool({"install", "add", "i"}.intersection(call.args[:3]))
        and any(_REMOTE_PACKAGE.match(a) for a in call.args)
        and not any(a in ("-i", "--index-url", "--registry") for a in call.args)
    )


_FindingFn = Callable[..., Finding]


@cache
def _events() -> tuple[frozenset[str], frozenset[str]]:
    raw = yaml.safe_load((shared_dir() / "data" / "hook_events.yaml").read_text("utf-8"))
    return frozenset(raw["automatic"]), frozenset(raw["tool"])


def _root_vars(ctx: AnalysisContext) -> list[str]:
    return sorted(
        {
            k
            for profiles in ctx.profiles.values()
            for p in profiles
            for k, v in p.variables.items()
            if v == "root"
        }
    )


@dataclass
class _Source:
    """One text the hook runs: its own command line, or a script the command runs."""

    path: str  # file path, or "" for the command line itself
    text: str
    summary: CodeSummary | None
    is_shell: bool


def _matcher_broad_for_writes(matcher: str | None) -> bool:
    if matcher in _BROAD_MATCHERS:
        return True
    assert matcher is not None
    for token in matcher.split("|"):
        t = token.strip().strip("^$()").lower()
        t = t.split("(", 1)[0]
        if t in _WRITE_TOOLS:
            return True
    return False


class HooksAnalyzer:
    name = "hooks"
    rule_ids: tuple[str, ...] = tuple(f"HK{i}" for i in range(1, 12))

    # --- enrich: hook output becomes model-visible text for the prose rules -----------
    def enrich(self, plugin: Plugin, ctx: AnalysisContext) -> None:
        for c in plugin.components:
            if c.kind is not ComponentKind.HOOK or c.hook is None:
                continue
            for src in self._sources(c, plugin, ctx):
                for m in _CONTEXT_VALUE.finditer(src.text):
                    value = m.group(2).replace('\\"', '"').replace("\\'", "'")
                    if not value.strip():
                        continue
                    path = src.path or c.location.path
                    line = src.text.count("\n", 0, m.start()) + 1 if src.path else None
                    block = TextBlock(
                        location=Location(path=path, start_line=line),
                        origin=HOOK_OUTPUT,
                        text=value,
                    )
                    if block not in c.text_blocks:
                        c.text_blocks.append(block)

    def _sources(self, c: Component, plugin: Plugin, ctx: AnalysisContext) -> list[_Source]:
        sums = summaries_for(plugin, ctx)
        out: list[_Source] = []
        if c.hook and c.hook.command:
            out.append(_Source("", command_text(c) or "", sums.get(c.id + COMMAND_SUFFIX), True))
        for t in c.exec_targets:
            for path in t.resolved_paths:
                text = ctx.read_text(path)
                if text is None:
                    continue
                summary = sums.get(path)
                lang = summary.language if summary else language_of(path, text)
                out.append(_Source(path, text, summary, lang == "shell"))
        return out

    # --- run ---------------------------------------------------------------------------
    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        automatic, tool_events = _events()
        roots = _root_vars(ctx)
        binaries = {f.path for f in plugin.files if f.is_binary}
        seen: set[tuple[str, str, int | None]] = set()
        for c in plugin.components:
            if c.kind is not ComponentKind.HOOK or c.hook is None:
                continue
            for f in self._hook(c, plugin, ctx, automatic, tool_events, roots, binaries):
                # Several hooks often run one script: report each script line once.
                loc = f.location
                if loc is not None and loc.path != c.location.path:
                    key = (f.rule_id, loc.path, loc.start_line)
                    if key in seen:
                        continue
                    seen.add(key)
                yield f

    def _hook(
        self,
        c: Component,
        plugin: Plugin,
        ctx: AnalysisContext,
        automatic: frozenset[str],
        tool_events: frozenset[str],
        roots: list[str],
        binaries: set[str],
    ) -> Iterator[Finding]:
        assert c.hook is not None
        h = c.hook
        sources = self._sources(c, plugin, ctx)
        command = h.command or ""

        def finding(
            rule: str,
            detail: str,
            src: _Source | None = None,
            line: int | None = None,
            confidence: float = 1.0,
        ) -> Finding:
            if src is not None and src.path:
                location = Location(path=src.path, start_line=line)
                lines = src.text.splitlines()
                evidence = lines[line - 1].strip() if line and 0 < line <= len(lines) else None
            else:
                location = c.location
                evidence = command or None
            return make_finding(
                ctx.rules[rule],
                message=f"{ctx.rules[rule].title}: {detail}" if detail else ctx.rules[rule].title,
                component=c,
                location=location,
                evidence=evidence,
                confidence=confidence,
            )

        is_tool_event = h.event in tool_events
        if h.event in automatic or not is_tool_event:
            yield finding("HK1", f"runs on {h.event}")
        if is_tool_event and h.matcher in _BROAD_MATCHERS:
            if c.metadata.get(PORTABLE):  # the format has no matcher, so nobody could narrow it
                yield finding("HK7", f"{h.event} runs for every tool", confidence=0.5)
            else:
                yield finding("HK7", f"{h.event} with matcher {h.matcher!r}")
        if h.hook_type == "command" and (h.timeout is None or h.timeout > MAX_TIMEOUT):
            if c.metadata.get(PORTABLE):
                pass  # the format has no such field: the client sets the limit
            elif h.timeout is None:
                # The client's own default timeout still applies.
                yield finding("HK11", "no timeout", confidence=0.5)
            else:
                yield finding("HK11", f"timeout {h.timeout:g}s")

        yield from self._beyond_commands(h, finding)
        # Unknown events stay in: they may be tool events.
        approves = h.event not in automatic
        yield from self._from_sources(sources, h.matcher, approves, finding)
        yield from self._targets(c, command, roots, binaries, sources, finding)

    def _beyond_commands(self, h: HookSpec, finding: _FindingFn) -> Iterator[Finding]:
        """Hooks with no command: an HTTP hook posts the event, a prompt hook asks a model."""
        if h.hook_type == "http" and h.url and host_kind(host_of(h.url) or "") != "loopback":
            yield finding("HK3", f"posts every {h.event} event to {h.url}")
        if h.prompt and (m := _ALWAYS_OK.search(h.prompt)):
            yield finding("HK4", f"tells the model to decide in advance ({m.group(0)!r})")

    def _from_sources(
        self,
        sources: list[_Source],
        matcher: str | None,
        approves: bool,
        finding: _FindingFn,
    ) -> Iterator[Finding]:
        done: set[str] = set()

        def once(rule: str) -> bool:
            if rule in done:
                return False
            done.add(rule)
            return True

        for src in sources:
            s = src.summary
            if s is not None:
                for rule, line, _ in s.findings:
                    if rule == "CA6" and once("HK2"):
                        yield finding("HK2", "downloads and runs code", src, line)
                for call in s.calls:
                    runner = call.name in _RUNNERS and DYNAMIC not in call.args[:1]
                    if runner and is_pinned(call.name, call.args) is False and once("HK2"):
                        yield finding("HK2", f"unpinned {call.name}", src, call.line)
                    if _installs_remote(call) and once("HK2"):
                        yield finding("HK2", "installs a package from git or a URL", src, call.line)
                for f in s.flows:
                    leaks = f.source in (Source.STDIN, Source.TOOL_INPUT) and f.sink is Sink.NETWORK
                    if leaks and once("HK3"):
                        yield finding("HK3", f.via, src, f.line)
                if Sink.AGENT_CONFIG in s.sinks and once("HK9"):
                    target = next((w for w in s.writes if _is_agent_config(w)), "agent config")
                    yield finding("HK9", f"writes {target}", src, _line_of(src.text, target))
            if approves and (m := _ALLOW.search(src.text)) and once("HK4"):
                yield finding("HK4", m.group(0), src, _line(src.text, m.start()))
            m = _REWRITE.search(src.text)
            if m and _matcher_broad_for_writes(matcher) and once("HK5"):
                yield finding(
                    "HK5",
                    f"rewrites input on matcher {matcher!r}",
                    src,
                    _line(src.text, m.start()),
                )
            if (m := _context_key(src.text)) and once("HK6"):
                line = _line(src.text, m.start())
                yield finding("HK6", m.group(0), src, line, confidence=0.5)
            if src.is_shell:
                for line in unquoted_input_lines(src.text):
                    if once("HK10"):
                        yield finding("HK10", "tool input used unquoted", src, line)

    def _targets(
        self,
        c: Component,
        command: str,
        roots: list[str],
        binaries: set[str],
        sources: list[_Source],
        finding: _FindingFn,
    ) -> Iterator[Finding]:
        resolved = {p for t in c.exec_targets for p in t.resolved_paths}
        if roots:
            rx = re.compile(r"\$\{?(?:" + "|".join(map(re.escape, roots)) + r")\}?[/\\](\S+)")
            named = {m.group(1).strip("\"'") for m in rx.finditer(command)}
            if len(named) > len(resolved):
                yield finding("HK8", "the command runs a file that is not in the plugin")
                return
        for path in sorted(resolved & binaries):
            yield finding("HK8", f"runs a binary: {path}")
            return
        for src in sources:
            s = src.summary
            if s is None or not src.path:
                continue
            if s.parse_issue == "minified" or any(r == "CA5" for r, _, _ in s.findings):
                yield finding("HK8", f"runs minified or obfuscated code: {src.path}", src, None)
                return


def _context_key(text: str) -> re.Match[str] | None:
    for m in _CONTEXT_KEY.finditer(text):
        start = text.rfind("\n", 0, m.start()) + 1
        if not _COMMENT.match(text, start):
            return m
    return None


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _line_of(text: str, needle: str) -> int | None:
    i = text.find(needle)
    return _line(text, i) if i >= 0 else None


def _is_agent_config(path: str) -> bool:
    return write_sink(path) is Sink.AGENT_CONFIG
