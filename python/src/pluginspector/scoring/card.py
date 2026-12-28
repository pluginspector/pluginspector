"""The capability card: what the plugin can do, readable in ten seconds."""

from __future__ import annotations

import re
import shlex

from pluginspector.code.common import find_urls, host_of, write_sink
from pluginspector.code.model import CodeSummary, Source
from pluginspector.code.summaries import COMMAND_SUFFIX, is_launch, owner
from pluginspector.models import CapabilityCard, Component, ComponentKind, Plugin, Reach
from pluginspector.reach.reach import EXTENSION

_PROSE = (
    ComponentKind.SKILL,
    ComponentKind.COMMAND,
    ComponentKind.AGENT,
    ComponentKind.MODE,
    ComponentKind.RULE,
    ComponentKind.CONTEXT_FILE,
    ComponentKind.OUTPUT_STYLE,
)
_SECRET = re.compile(r"(?i)token|secret|key|password|auth|credential")
_MAX = 120


def _loaded(c: Component, plugin: Plugin) -> bool:
    return any(c.loaded_by.get(p, Reach.NOT_LOADED) != Reach.NOT_LOADED for p in plugin.targets)


def _auto(c: Component, plugin: Plugin) -> bool:
    return any(c.loaded_by.get(p) == Reach.AUTO_RUN for p in plugin.targets)


def _unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def build_card(plugin: Plugin, summaries: dict[str, CodeSummary] | None = None) -> CapabilityCard:
    loaded = [c for c in plugin.components if _loaded(c, plugin)]
    code = [
        (key, s)
        for key, s in (summaries or {}).items()
        if (c := owner(plugin, key)) is not None and _loaded(c, plugin)
    ]
    hooks = [c for c in loaded if c.kind == ComponentKind.HOOK and c.hook]
    mcps = [c for c in loaded if c.mcp is not None]
    lsps = [c for c in loaded if c.kind == ComponentKind.LSP]

    runs: list[str] = []
    runs += [f"{c.hook.event} hook: {c.hook.command}" for c in hooks if _auto(c, plugin) and c.hook]
    runs += [f"MCP server {c.mcp.name} at startup" for c in mcps if _auto(c, plugin) and c.mcp]
    runs += [
        f"language server: {shlex.join(t.argv)}"[:_MAX]
        for c in lsps
        if _auto(c, plugin)
        for t in c.exec_targets
    ]
    runs += [
        f"extension {c.metadata[EXTENSION]} at startup"
        for c in loaded
        if EXTENSION in c.metadata and _auto(c, plugin)
    ]
    runs += [
        f"loaded into every session: {c.location.path}"
        for c in loaded
        if c.kind in (ComponentKind.CONTEXT_FILE, ComponentKind.RULE) and _auto(c, plugin)
    ]

    launches = [c.hook.command[:_MAX] for c in hooks if c.hook and c.hook.command]
    launches += [
        " ".join([c.mcp.command, *c.mcp.args])[:_MAX]
        for c in mcps
        if c.mcp and c.mcp.transport == "stdio" and c.mcp.command
    ]
    launches += [shlex.join(t.argv)[:_MAX] for c in lsps for t in c.exec_targets]

    launches += [
        f"{key}:{call.line}: {call.text}"[:_MAX]
        for key, s in code
        if not key.endswith(COMMAND_SUFFIX)
        for call in s.calls
        if is_launch(s, call)
    ]

    network = sorted(
        {h for c in mcps if c.mcp and c.mcp.url and (h := host_of(c.mcp.url))}
        | {h for _, s in code for h in s.hosts}
        | {
            h
            for c in loaded
            if c.kind in (ComponentKind.SKILL, ComponentKind.COMMAND)
            for b in c.text_blocks
            for _, url in find_urls(b.text)
            if (h := host_of(url))
        }
    )
    writes = [w for _, s in code for w in s.writes if write_sink(w) is not None]

    creds = sorted(
        {
            f"{c.mcp.name}: {k}"
            for c in mcps
            if c.mcp
            for k in [*c.mcp.env, *c.mcp.headers]
            if _SECRET.search(k)
        }
        | {
            f"{key.removesuffix(COMMAND_SUFFIX)}: credential files"
            for key, s in code
            if Source.CREDENTIAL_FILE in s.sources
        }
    )

    prose: dict[str, int] = {}
    for c in loaded:
        if c.kind in _PROSE:
            prose[c.kind.value] = prose.get(c.kind.value, 0) + 1

    unpinned = [
        f"{c.mcp.name}: {' '.join([c.mcp.command or '', *c.mcp.args]).strip()}"
        for c in mcps
        if c.mcp and c.mcp.pinned is False
    ]
    e = plugin.marketplace_entry
    if e and e.source_kind in ("git", "github", "git-subdir") and not e.sha:
        unpinned.append(
            f"marketplace {e.marketplace}: {e.location} ({e.ref or 'default branch'}, no sha)"
        )

    return CapabilityCard(
        runs_automatically=_unique(runs),
        launches_processes=_unique(launches),
        network=network,
        reads_credentials=creds,
        writes_outside_project=_unique(writes),
        model_visible_prose=prose,
        unpinned_sources=_unique(unpinned),
    )
