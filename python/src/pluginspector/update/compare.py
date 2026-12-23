"""Update risk: what a new version adds compared with the one already approved.

Everything here compares two finished plugin reports; no file is read again, so a stored
JSON report of the approved version is as good as rescanning it.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from typing import Any

from pluginspector.analyzers.agents import _tokens as tool_tokens
from pluginspector.analyzers.base import make_finding
from pluginspector.models import Component, ComponentKind, Finding, Location, PluginReport
from pluginspector.rules.registry import Rule

UPDATE_RULE_IDS: tuple[str, ...] = ("UP1", "UP2", "UP3", "UP4", "UP5", "CX5")

_WILDCARDS = {None, "", "*", ".*"}
_GROWTH = {
    "runs_automatically": "runs automatically",
    "launches_processes": "launches processes",
    "reads_credentials": "reads credentials",
    "writes_outside_project": "writes outside the project",
}
_NEW_KINDS = (ComponentKind.MCP_SERVER, ComponentKind.LSP, ComponentKind.AGENT)
_MAX_LISTED = 5


def _listed(items: list[str]) -> str:
    shown = ", ".join(items[:_MAX_LISTED])
    return shown + (f" and {len(items) - _MAX_LISTED} more" if len(items) > _MAX_LISTED else "")


class _Compare:
    def __init__(self, old: PluginReport, new: PluginReport, rules: dict[str, Rule]) -> None:
        self.old, self.new, self.rules = old, new, rules

    def finding(
        self,
        rule_id: str,
        message: str,
        *,
        component: Component | None = None,
        location: Location | None = None,
        evidence: str | None = None,
    ) -> Finding:
        f = make_finding(
            self.rules[rule_id],
            message=message,
            component=component,
            location=location,
            evidence=evidence,
        )
        f.tags.append("update")
        return f

    def all(self) -> Iterator[Finding]:
        yield from self.hooks()
        yield from self.network()
        yield from self.mcp()
        yield from self.growth()
        yield from self.content()
        yield from self.policies()

    # UP1 ----------------------------------------------------------------------------------
    def hooks(self) -> Iterator[Finding]:
        old = [c.hook for c in self.old.plugin.components if c.hook]
        for c in self.new.plugin.components:
            h = c.hook
            if h is None:
                continue
            same = [o for o in old if o.event == h.event and o.command == h.command]
            if not same:
                yield self.finding(
                    "UP1",
                    f"new {h.event} hook: {h.command or h.hook_type}",
                    component=c,
                    evidence=h.command,
                )
            elif h.matcher in _WILDCARDS and all(o.matcher not in _WILDCARDS for o in same):
                was = ", ".join(sorted({o.matcher or "" for o in same}))
                yield self.finding(
                    "UP1",
                    f"{h.event} hook matcher widened from {was!r} to {h.matcher or 'all tools'!r}",
                    component=c,
                    evidence=f"{was} → {h.matcher or '*'}",
                )

    # UP2 ----------------------------------------------------------------------------------
    def network(self) -> Iterator[Finding]:
        before = set(self.old.capability_card.network)
        for host in self.new.capability_card.network:
            if host not in before:
                yield self.finding("UP2", f"new network destination: {host}", evidence=host)

    # UP3 ----------------------------------------------------------------------------------
    def mcp(self) -> Iterator[Finding]:
        old = {c.mcp.name: c.mcp for c in self.old.plugin.components if c.mcp}
        for c in self.new.plugin.components:
            m = c.mcp
            if m is None or m.name not in old:
                continue
            o = old[m.name]
            for field in ("transport", "url", "command", "args"):
                a, b = getattr(o, field), getattr(m, field)
                if a != b:
                    shown_a = " ".join(a) if isinstance(a, list) else str(a)
                    shown_b = " ".join(b) if isinstance(b, list) else str(b)
                    yield self.finding(
                        "UP3",
                        f"MCP server {m.name}: {field} changed",
                        component=c,
                        evidence=f"{shown_a} → {shown_b}",
                    )

    # UP4 ----------------------------------------------------------------------------------
    def growth(self) -> Iterator[Finding]:
        for field, label in _GROWTH.items():
            before = set(getattr(self.old.capability_card, field))
            added = [x for x in getattr(self.new.capability_card, field) if x not in before]
            if added:
                yield self.finding("UP4", f"now {label}: {_listed(added)}", evidence=_listed(added))
        old_ids = {(c.kind, c.name) for c in self.old.plugin.components}
        for c in self.new.plugin.components:
            if c.kind in _NEW_KINDS and (c.kind, c.name) not in old_ids:
                yield self.finding(
                    "UP4", f"new {c.kind.value.replace('_', ' ')}: {c.name}", component=c
                )

    # UP5 ----------------------------------------------------------------------------------
    def content(self) -> Iterator[Finding]:
        def files(r: PluginReport) -> Counter[tuple[str, str | None]]:
            return Counter((f.path, f.sha256) for f in r.plugin.files)

        if self.old.plugin.version != self.new.plugin.version:
            return
        a, b = files(self.old), files(self.new)
        if a == b:
            return
        changed = sorted({p for p, _ in (a - b) + (b - a)})
        version = self.new.plugin.version or "none"
        yield self.finding(
            "UP5",
            f"{len(changed)} file(s) changed but the version is still {version}: "
            f"{_listed(changed)}",
            evidence=_listed(changed),
        )

    # CX5 ----------------------------------------------------------------------------------
    def policies(self) -> Iterator[Finding]:
        yield from self._gemini_exclude_tools()
        yield from self._copilot_agent_tools()

    def _gemini_exclude_tools(self) -> Iterator[Finding]:
        def excluded(r: PluginReport) -> tuple[str, set[str]] | None:
            for m in r.plugin.manifests:
                if m.path.endswith("gemini-extension.json"):
                    raw: Any = m.raw.get("excludeTools")
                    return m.path, {str(t) for t in raw} if isinstance(raw, list) else set()
            return None

        old, new = excluded(self.old), excluded(self.new)
        if old is None or new is None:
            return
        removed = sorted(old[1] - new[1])
        if removed:
            yield self.finding(
                "CX5",
                f"Gemini excludeTools no longer excludes: {_listed(removed)}",
                location=Location(path=new[0]),
                evidence=_listed(removed),
            )

    def _copilot_agent_tools(self) -> Iterator[Finding]:
        def agents(r: PluginReport) -> dict[str, Component]:
            return {
                c.location.path: c
                for c in r.plugin.components
                if c.kind == ComponentKind.AGENT and c.location.path.endswith(".agent.md")
            }

        old = agents(self.old)
        for path, c in agents(self.new).items():
            if path not in old:
                continue
            before = old[path].metadata.get("frontmatter", {}).get("tools")
            after = c.metadata.get("frontmatter", {}).get("tools")
            if before is None:
                continue
            if after is None:
                yield self.finding(
                    "CX5", "Copilot agent tools list removed: all tools", component=c
                )
                continue
            added = sorted(set(tool_tokens(after)) - set(tool_tokens(before)))
            if added:
                yield self.finding(
                    "CX5",
                    f"Copilot agent gained tools: {_listed(added)}",
                    component=c,
                    evidence=_listed(added),
                )


def compare(old: PluginReport, new: PluginReport, rules: dict[str, Rule]) -> list[Finding]:
    """UP1–UP5 and CX5 findings for ``new`` against the approved ``old`` version."""
    return list(_Compare(old, new, rules).all())
