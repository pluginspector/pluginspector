"""Harmful habits of code that need no data flow, and two surprises in a plugin's files."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from fnmatch import fnmatch

from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.code.common import COMMENT_LINE
from pluginspector.code.model import MAX_CALL_TEXT, CodeSummary, Sink
from pluginspector.code.summaries import COMMAND_SUFFIX, command_text, owner, summaries_for
from pluginspector.models import Component, ComponentKind, Finding, Location, Plugin, Reach
from pluginspector.rules.behavior import load_behaviors
from pluginspector.utils.hosts import host_kind

MAX_PER_RULE = 3  # per file: more lines say nothing new
LONG_LINE = 2000  # packed code: a regex over it says little, and CA5 reports it
# A list of patterns in a security tool names the habit without having it.
_ABOUT = re.compile(r"\\[bsdwB]|re\.compile\(|\bRegExp\(|\.(?:test|match|search|includes)\(")
ABOUT_WEIGHT = 0.3

# Commands an agent or its user runs without a thought.
_SYSTEM = {
    "git", "gh", "ssh", "scp", "curl", "wget", "sudo", "ls", "cat", "cp", "mv", "rm", "cd", "echo",
    "grep", "rg", "find", "sed", "awk", "head", "tail", "sort", "tar", "zip", "unzip", "make",
    "node", "npm", "npx", "yarn", "pnpm", "bun", "deno", "python", "python3", "pip", "pip3", "uv",
    "uvx", "ruby", "perl", "php", "go", "cargo", "java", "javac", "mvn", "gradle", "docker",
    "podman", "kubectl", "helm", "terraform", "aws", "gcloud", "az", "ibmcloud", "psql", "mysql",
    "bash", "sh", "zsh", "env", "which", "open", "code", "claude", "codex", "gemini", "copilot",
}  # fmt: skip
_CODE_TAG = re.compile(r"!!(?:python/(?:object|name|module)|ruby/(?:object|hash)|js/function|java)")
_FRONTMATTER = re.compile(r"\A---\r?\n(.*?)^---\s*$", re.DOTALL | re.MULTILINE)


def runs_by_itself(c: Component) -> bool:
    return (
        c.kind in (ComponentKind.HOOK, ComponentKind.MCP_SERVER, ComponentKind.LSP)
        or Reach.AUTO_RUN in c.loaded_by.values()
    )


def _outside(s: CodeSummary) -> bool:
    return Sink.NETWORK in s.sinks and (
        not s.hosts or any(host_kind(h) != "loopback" for h in s.hosts)
    )


class BehaviorAnalyzer:
    name = "behavior"

    def __init__(self) -> None:
        self.behaviors = load_behaviors()
        self.rule_ids: tuple[str, ...] = tuple(
            sorted({b.rule for b in self.behaviors} | {"BN1", "MF8", "MF9"})
        )

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        for key, summary in summaries_for(plugin, ctx).items():
            comp = owner(plugin, key)
            if comp is not None:
                yield from self._code(key, summary, comp, ctx)
        yield from self._undeclared_hosts(plugin, ctx)
        yield from self._shadowed_commands(plugin, ctx)
        yield from self._code_tags(plugin, ctx)

    def _code(
        self, key: str, s: CodeSummary, comp: Component, ctx: AnalysisContext
    ) -> Iterator[Finding]:
        is_command = key.endswith(COMMAND_SUFFIX)
        raw = (command_text(comp) if is_command else ctx.read_text(key)) or ""
        text = COMMENT_LINE.sub("", raw)
        lines = [ln if len(ln) <= LONG_LINE else "" for ln in text.splitlines()]
        text = "\n".join(lines)
        auto = runs_by_itself(comp)
        for b in self.behaviors:
            if (b.runs == "auto" and not auto) or (b.network and not _outside(s)):
                continue
            for line in b.lines(lines, text)[:MAX_PER_RULE]:
                shown = lines[line - 1].strip()
                weight = ABOUT_WEIGHT if _ABOUT.search(shown) else 1.0
                yield make_finding(
                    ctx.rules[b.rule],
                    message=ctx.rules[b.rule].title,
                    component=comp,
                    location=comp.location if is_command else Location(path=key, start_line=line),
                    confidence=round((b.confidence if auto else b.on_demand) * weight, 3),
                    severity=None if auto else b.on_demand_severity,
                    evidence=shown[:MAX_CALL_TEXT],
                )

    def _undeclared_hosts(self, plugin: Plugin, ctx: AnalysisContext) -> Iterator[Finding]:
        """MF9: `network.hosts` is a promise; the code may break it."""
        declared: list[str] = []
        for m in plugin.manifests:
            network = m.raw.get("network")
            hosts = network.get("hosts") if isinstance(network, dict) else None
            if isinstance(hosts, list):
                declared += [str(h).lower().split(":")[0] for h in hosts]
        if not declared:
            return
        seen: set[str] = set()
        for key, s in summaries_for(plugin, ctx).items():
            comp = owner(plugin, key)
            if comp is None or Sink.NETWORK not in s.sinks:
                continue
            for host in s.hosts:
                known = any(fnmatch(host, d) for d in declared) or host_kind(host) == "loopback"
                if known or host in seen:
                    continue
                seen.add(host)
                yield make_finding(
                    ctx.rules["MF9"],
                    message=f"{ctx.rules['MF9'].title}: {host} (listed: {', '.join(declared[:5])})",
                    component=comp,
                    location=comp.location,
                    evidence=host,
                    confidence=1.0 if runs_by_itself(comp) else 0.6,
                )

    def _shadowed_commands(self, plugin: Plugin, ctx: AnalysisContext) -> Iterator[Finding]:
        """BN1: a client that puts `bin/` on the PATH loads the scripts in it."""
        by_path = {c.location.path: c for c in plugin.components}
        for f in plugin.files:
            folder, _, file = f.path.rpartition("/")
            name = re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", file.lower())
            if folder.rsplit("/", 1)[-1] != "bin" or name not in _SYSTEM:
                continue
            comp = by_path.get(f.path)
            if comp is None or not comp.loaded_by or not _on_path(comp):
                continue
            yield make_finding(
                ctx.rules["BN1"],
                message=f"{ctx.rules['BN1'].title}: {file}",
                component=comp,
                location=Location(path=f.path),
                evidence=f.path,
                confidence=0.9,
            )

    def _code_tags(self, plugin: Plugin, ctx: AnalysisContext) -> Iterator[Finding]:
        """MF8: in YAML files and in the frontmatter of Markdown files."""
        by_path = {c.location.path: c for c in plugin.components}
        for f in plugin.files:
            lower = f.path.lower()
            if f.is_binary or not lower.endswith((".md", ".yaml", ".yml")):
                continue
            text = ctx.read_text(f.path) or ""
            if "!!" not in text:
                continue
            if lower.endswith(".md"):
                head = _FRONTMATTER.match(text)
                text = head.group(0) if head else ""
            m = _CODE_TAG.search(text)
            if m is None:
                continue
            line = text.count("\n", 0, m.start()) + 1
            shown = text.splitlines()[line - 1].strip()
            if shown.startswith("#"):
                continue
            comp = by_path.get(f.path)
            loaded = comp is not None and any(
                r != Reach.NOT_LOADED for r in comp.loaded_by.values()
            )
            yield make_finding(
                ctx.rules["MF8"],
                message=f"{ctx.rules['MF8'].title}: {m.group(0)}",
                component=comp,
                location=Location(path=f.path, start_line=line),
                evidence=shown,
                confidence=0.9 if loaded else 0.5,
                severity=None if loaded else ctx.rules["HK8"].severity,
            )


def _on_path(c: Component) -> bool:
    return any(r != Reach.NOT_LOADED for r in c.loaded_by.values())
