"""What a plugin uses that lies outside its files, so that no scan of them can judge it."""

from __future__ import annotations

from collections.abc import Iterable

from pluginspector.code.common import host_of
from pluginspector.code.model import DYNAMIC, CodeSummary, Sink
from pluginspector.code.summaries import COMMAND_SUFFIX, owner
from pluginspector.models import ComponentKind, NotChecked, Plugin
from pluginspector.parse.mcp import package_of, prog_name
from pluginspector.reach.references import BEHIND_RUNNER
from pluginspector.scoring.card import is_loaded

_LOCAL = ("localhost", "127.0.0.1", "0.0.0.0", "::1")  # noqa: S104 - names, not a bind
_MAX = 120


def not_checked(
    plugin: Plugin, summaries: dict[str, CodeSummary], links: Iterable[str] = ()
) -> list[NotChecked]:
    found: dict[tuple[str, str], NotChecked] = {}

    def add(kind: str, name: str) -> None:
        if DYNAMIC in name:
            return
        item = NotChecked.model_validate({"kind": kind, "name": name[:_MAX]})
        found.setdefault((kind, item.name), item)

    for c in plugin.components:
        if not is_loaded(c, plugin):
            continue
        url = c.mcp.url if c.mcp else c.hook.url if c.hook else None
        if url and (host := host_of(url)) and host not in _LOCAL:
            add("server", host)
        behind = [t.argv for t in c.exec_targets if t.origin == BEHIND_RUNNER]
        targets = [t.argv for t in c.exec_targets] if c.kind is ComponentKind.LSP else []
        if c.mcp is not None and c.mcp.command:
            targets = [[c.mcp.command, *c.mcp.args]]
        ours = behind or any(
            t.resolved_paths for t in c.exec_targets
        )  # a program of the plugin: read
        for argv in targets:
            if package := package_of(argv[0], argv[1:]):
                add("package", package)
            elif not ours:
                add("program", prog_name(argv[0]))
    for key, s in summaries.items():
        c2 = owner(plugin, key)
        if c2 is None or not is_loaded(c2, plugin):
            continue
        if s.language == "shell":
            for call in s.calls:
                if package := package_of(call.name, call.args):
                    add("package", package)
        if Sink.NETWORK in s.sinks and not s.hosts:
            add("address", key.removesuffix(COMMAND_SUFFIX))
    for address in links:
        add("link", address)
    return sorted(found.values(), key=lambda n: (_ORDER.index(n.kind), n.name))


_ORDER = ("package", "program", "server", "address", "link")
