"""Turn findings into a 0-100 score, a severity band and a verdict."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence

from pluginspector.models import (
    AnalysisCompleteness,
    Component,
    ComponentKind,
    Finding,
    RiskAssessment,
    Severity,
    Verdict,
)

# A finding about a component no target client loads (CX4) must not be amplified by
# that component's kind: the hook or script it points at never runs.
UNLOADED_TAG = "unloaded"
_EXEC = {ComponentKind.SCRIPT, ComponentKind.BINARY}
_INERT_KINDS = {ComponentKind.DOC, ComponentKind.ASSET}


def _multiplier(f: Finding, c: Component | None) -> float:
    if c is None:
        return 1.0
    if f.inert or UNLOADED_TAG in f.tags:
        return 0.5
    if c.kind == ComponentKind.HOOK:
        return 1.5
    if c.kind in _EXEC or (
        c.kind == ComponentKind.MCP_SERVER and c.mcp is not None and c.mcp.transport == "stdio"
    ):
        return 1.3
    if c.kind in _INERT_KINDS:
        return 0.5
    return 1.0


def _band(s: int) -> tuple[Severity, Verdict]:
    if s <= 20:
        return Severity.LOW, Verdict.SAFE
    if s <= 50:
        return Severity.MEDIUM, Verdict.CAUTION
    if s <= 80:
        return Severity.HIGH, Verdict.DO_NOT_INSTALL
    return Severity.CRITICAL, Verdict.DO_NOT_INSTALL


def score(
    findings: Sequence[Finding],
    components: Mapping[str, Component],
    completeness: AnalysisCompleteness,
) -> RiskAssessment:
    groups: dict[str, list[float]] = {}
    for f in findings:
        comp = components.get(f.component_id) if f.component_id else None
        base = f.severity.points * f.confidence * _multiplier(f, comp)
        groups.setdefault(f.rule_id, []).append(base)
    total = sum(
        b * 0.5**i for bases in groups.values() for i, b in enumerate(sorted(bases, reverse=True))
    )
    value = min(100, math.floor(total + 0.5))
    severity, verdict = _band(value)
    reasons: list[str] = []
    critical = sorted(
        {f.rule_id for f in findings if f.severity == Severity.CRITICAL and not f.inert}
    )
    if critical:
        verdict = Verdict.DO_NOT_INSTALL
        reasons += [f"active CRITICAL finding: {r}" for r in critical]
    if not completeness.complete and verdict == Verdict.SAFE:
        verdict = Verdict.CAUTION
        reasons.append("scan incomplete")
    return RiskAssessment(score=value, severity=severity, verdict=verdict, reasons=reasons)
