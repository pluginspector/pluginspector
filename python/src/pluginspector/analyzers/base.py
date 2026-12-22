"""The analyzer contract and the one way to make a finding."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from typing import Protocol

from pluginspector.analyzers.context import AnalysisContext
from pluginspector.models import Component, Finding, Location, Plugin, Severity
from pluginspector.rules.registry import Rule

MAX_EVIDENCE = 300


class Analyzer(Protocol):
    """An analyzer may also define ``enrich(plugin, ctx) -> None``. The runner calls every
    enrich before any run; enrich may only append TextBlocks to components."""

    name: str
    rule_ids: tuple[str, ...]

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]: ...


def make_finding(
    rule: Rule,
    *,
    message: str,
    component: Component | None,
    location: Location | None,
    confidence: float = 1.0,
    evidence: str | None = None,
    severity: Severity | None = None,
) -> Finding:
    if location is None and component is not None:
        location = component.location
    if evidence is not None:
        evidence = evidence[:MAX_EVIDENCE]
    key = "|".join(
        [
            rule.id,
            location.path if location else "",
            str(location.start_line) if location and location.start_line is not None else "",
            evidence or "",
        ]
    )
    return Finding(
        rule_id=rule.id,
        title=rule.title,
        severity=severity or rule.severity,
        confidence=confidence,
        message=message,
        component_id=component.id if component else None,
        location=location,
        evidence=evidence,
        loaded_by=dict(component.loaded_by) if component else {},
        tags=list(rule.owasp),
        fingerprint=hashlib.sha256(key.encode("utf-8", errors="replace")).hexdigest()[:16],
    )
