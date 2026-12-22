"""Cap findings in files no target client loads, and point them out once (CX4)."""

from __future__ import annotations

from pluginspector.analyzers.base import make_finding
from pluginspector.models import Finding, Plugin, Reach, Severity
from pluginspector.rules.registry import Rule
from pluginspector.scoring.score import UNLOADED_TAG

_SERIOUS = {Severity.HIGH, Severity.CRITICAL}


def apply_reach(findings: list[Finding], plugin: Plugin, rules: dict[str, Rule]) -> list[Finding]:
    comps = {c.id: c for c in plugin.components}
    out: list[Finding] = []
    inert_serious: dict[str, Finding] = {}
    for f in findings:
        comp = comps.get(f.component_id) if f.component_id else None
        if comp is None or not plugin.targets:
            out.append(f)
            continue
        if all(comp.loaded_by.get(p, Reach.NOT_LOADED) == Reach.NOT_LOADED for p in plugin.targets):
            capped = f.model_copy(
                update={
                    "original_severity": f.severity,
                    "severity": Severity.LOW,
                    "inert": True,
                    "tags": [*f.tags, "inert"],
                }
            )
            out.append(capped)
            if f.severity in _SERIOUS:
                inert_serious.setdefault(comp.location.path, f)
        else:
            out.append(f)
    for path, original in inert_serious.items():
        comp = comps.get(original.component_id or "")
        targets = ", ".join(sorted(plugin.targets))
        note = make_finding(
            rules["CX4"],
            message=f"{path} has a {original.severity} finding ({original.rule_id}) "
            f"but no target client loads it ({targets})",
            component=comp,
            location=comp.location if comp else None,
            evidence=original.rule_id,
        )
        out.append(note.model_copy(update={"tags": [*note.tags, UNLOADED_TAG]}))
    return out
