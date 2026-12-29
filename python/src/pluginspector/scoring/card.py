"""The capability card: what the plugin can do, readable in ten seconds."""

from __future__ import annotations

import re
import shlex

from pluginspector.code.common import find_urls, host_of, write_sink
from pluginspector.code.model import CodeSummary, Sink, Source
from pluginspector.code.summaries import COMMAND_SUFFIX, is_launch, owner
from pluginspector.models import CapabilityCard, Component, ComponentKind, Plugin, Reach
from pluginspector.reach.reach import EXTENSION
from pluginspector.reach.references import BEHIND_RUNNER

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


def is_loaded(c: Component, plugin: Plugin) -> bool:
    return any(c.loaded_by.get(p, Reach.NOT_LOADED) != Reach.NOT_LOADED for p in plugin.targets)


def _auto(c: Component, plugin: Plugin) -> bool:
    return any(c.loaded_by.get(p) == Reach.AUTO_RUN for p in plugin.targets)


def _unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def build_card(plugin: Plugin, summaries: dict[str, CodeSummary] | None = None) -> CapabilityCard:
    loaded = [c for c in plugin.components if is_loaded(c, plugin)]
    code = [
        (key, s)
        for key, s in (summaries or {}).items()
        if (c := owner(plugin, key)) is not None and is_loaded(c, plugin)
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
        if t.origin != BEHIND_RUNNER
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
    launches += [
        shlex.join(t.argv)[:_MAX] for c in lsps for t in c.exec_targets if t.origin != BEHIND_RUNNER
    ]

    # Code that something runs by itself, against code the agent has to decide to run.
    auto_code = {key for key, _ in code if (o := owner(plugin, key)) and _auto(o, plugin)}
    by_code = {
        key: [
            f"{key}:{call.line}: {call.text}"[:_MAX]
            for call in s.calls
            if is_launch(s, call) and not key.endswith(COMMAND_SUFFIX)
        ]
        for key, s in code
    }
    launches += [x for found in by_code.values() for x in found]
    commands = [
        (c.hook.command[:_MAX], _auto(c, plugin)) for c in hooks if c.hook and c.hook.command
    ]
    always = {text for text, auto in commands if auto}
    optional = [text for text, _ in commands if text not in always]
    optional += [x for key, found in by_code.items() if key not in auto_code for x in found]

    by_default: set[str] = set()
    on_use: set[str] = set()
    for c in loaded:  # remote servers, and hooks that post what happens to an address
        url = c.mcp.url if c.mcp else c.hook.url if c.hook else None
        if url and (host := host_of(url)):
            (by_default if _auto(c, plugin) else on_use).add(host)
    for key, s in code:
        if Sink.NETWORK in s.sinks:
            (by_default if key in auto_code else on_use).update(s.hosts)

    network = sorted(
        by_default
        | on_use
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
        launches_optional=_unique(optional),
        network=network,
        connects_by_default=sorted(by_default),
        connects_optional=sorted(on_use - by_default),
        names_hosts=sorted(set(network) - by_default - on_use),
        reads_credentials=creds,
        writes_outside_project=_unique(writes),
        model_visible_prose=prose,
        unpinned_sources=_unique(unpinned),
    )
