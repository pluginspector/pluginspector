"""Turn findings into a 0-100 score, a severity band and a verdict."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence

from pluginspector.models import (
    AnalysisCompleteness,
    Component,
    ComponentKind,
    Finding,
    Reach,
    RiskAssessment,
    Severity,
    Verdict,
)

# A finding about a component no target client loads (CX4) must not be amplified by
# that component's kind: the hook or script it points at never runs.
UNLOADED_TAG = "unloaded"
# A finding the optional LLM review disputed: it stays in the report at half weight.
# CRITICAL findings are never re-weighted (the LLM can never clear a CRITICAL).
LLM_UNCONFIRMED_TAG = "llm-unconfirmed"
STRONG = 0.6
# A permission asked for openly is a reason to look, not proof of harm: honest plugins ask too.
_ASKS = {"CM1"}
_EXEC = {ComponentKind.SCRIPT, ComponentKind.BINARY}
_INERT_KINDS = {ComponentKind.DOC, ComponentKind.ASSET}


def _multiplier(f: Finding, c: Component | None) -> float:
    m = _component_multiplier(f, c)
    if LLM_UNCONFIRMED_TAG in f.tags and f.severity != Severity.CRITICAL:
        m *= 0.5
    return m


def _component_multiplier(f: Finding, c: Component | None) -> float:
    if c is None:
        return 1.0
    if f.inert or UNLOADED_TAG in f.tags:
        return 0.5
    if c.kind == ComponentKind.HOOK:
        return 1.5
    if c.kind in _EXEC and Reach.AUTO_RUN not in c.loaded_by.values():
        return 1.0  # runs only when the agent is asked to, behind its permission prompt
    if c.kind in _EXEC or (
        c.kind == ComponentKind.MCP_SERVER and c.mcp is not None and c.mcp.transport == "stdio"
    ):
        return 1.3
    if c.kind in _INERT_KINDS and not c.referenced_by and not f.rule_id.startswith("MT"):
        return 0.5  # nothing that loads points at it
    return 1.0


def _strong(f: Finding) -> bool:
    """Enough, on its own, to tell someone not to install."""
    if f.rule_id in _ASKS:
        return False
    return not f.inert and f.severity.rank >= Severity.HIGH.rank and f.confidence >= STRONG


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
    # Findings accepted in a baseline count for nothing.
    findings = [f for f in findings if f.baseline is None]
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
    elif verdict == Verdict.DO_NOT_INSTALL and not any(_strong(f) for f in findings):
        verdict = Verdict.CAUTION
        reasons.append("many weak signals, no strong one")
    if not completeness.complete and verdict == Verdict.SAFE:
        verdict = Verdict.CAUTION
        reasons.append("scan incomplete")
    return RiskAssessment(score=value, severity=severity, verdict=verdict, reasons=reasons)


def apply_llm_floor(static: RiskAssessment, final: RiskAssessment, disputed: int) -> RiskAssessment:
    """The LLM may lower a verdict, never to SAFE from a static verdict that was not SAFE.

    It may raise SAFE to CAUTION. DO NOT INSTALL takes proof from a fixed rule.
    """
    reasons = list(final.reasons)
    verdict = final.verdict
    order = [Verdict.SAFE, Verdict.CAUTION, Verdict.DO_NOT_INSTALL]
    if static.verdict != Verdict.SAFE and verdict == Verdict.SAFE:
        verdict = Verdict.CAUTION
        reasons.append("LLM review cannot clear a static verdict")
    if verdict == Verdict.DO_NOT_INSTALL and static.verdict != Verdict.DO_NOT_INSTALL:
        verdict = Verdict.CAUTION
        reasons.append("LLM review alone cannot say do not install")
    if disputed and order.index(verdict) < order.index(static.verdict):
        reasons.append(f"LLM review disputed {disputed} finding{'s' if disputed != 1 else ''}")
    return final.model_copy(update={"verdict": verdict, "reasons": reasons})
