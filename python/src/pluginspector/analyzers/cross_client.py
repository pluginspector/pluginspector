"""CX1 trust differs by client, CX2 variables some clients do not set, CX3 target cannot load."""

from __future__ import annotations

from collections.abc import Iterable

from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.ir.components import PORTABLE
from pluginspector.models import ComponentKind, Finding, Plugin, Reach


class CrossClientAnalyzer:
    name = "cross_client"
    rule_ids: tuple[str, ...] = ("CX1", "CX2", "CX3")

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        for c in plugin.components:
            if c.kind == ComponentKind.HOOK:
                auto = sorted(p for p, r in c.loaded_by.items() if r == Reach.AUTO_RUN)
                asks = sorted(p for p, r in c.loaded_by.items() if r == Reach.ON_DEMAND)
                # In the portable format that is the clients' choice, not the author's.
                if auto and asks and not c.metadata.get(PORTABLE):
                    yield make_finding(
                        ctx.rules["CX1"],
                        message=f"{c.id} runs automatically on {', '.join(auto)} "
                        f"but needs approval on {', '.join(asks)}",
                        component=c,
                        location=None,
                    )
            for t in c.exec_targets:
                for platform, names in sorted(t.unresolved.items()):
                    if names and c.loaded_by.get(platform, Reach.NOT_LOADED) != Reach.NOT_LOADED:
                        yield make_finding(
                            ctx.rules["CX2"],
                            message=f"{c.id}: {', '.join(names)} is not set by {platform}",
                            component=c,
                            location=None,
                            evidence=t.command,
                        )
        if not plugin.targets_auto_detected:
            for platform in sorted(plugin.targets):
                if not any(
                    c.loaded_by.get(platform, Reach.NOT_LOADED) != Reach.NOT_LOADED
                    for c in plugin.components
                ):
                    yield make_finding(
                        ctx.rules["CX3"],
                        message=f"--platform {platform}: this plugin has no files {platform} loads",
                        component=None,
                        location=None,
                    )
