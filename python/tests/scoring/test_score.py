import pytest

from pluginspector.models import (
    AnalysisCompleteness,
    CompletenessIssue,
    Component,
    ComponentKind,
    Finding,
    Location,
    McpSpec,
    Severity,
    Verdict,
)
from pluginspector.scoring.score import score

COMPLETE = AnalysisCompleteness(complete=True, coverage=1.0, issues=[])
KINDS = {
    "hook": ComponentKind.HOOK,
    "skill": ComponentKind.SKILL,
    "doc": ComponentKind.DOC,
    "script": ComponentKind.SCRIPT,
}
COMPONENTS = {
    cid: Component(id=cid, kind=kind, name=cid, location=Location(path=cid))
    for cid, kind in KINDS.items()
}
COMPONENTS["mcp"] = Component(
    id="mcp",
    kind=ComponentKind.MCP_SERVER,
    name="m",
    location=Location(path="m"),
    mcp=McpSpec(
        name="m",
        transport="stdio",
        command="x",
        args=[],
        env={},
        url=None,
        headers={},
        auth=None,
        pinned=None,
    ),
)


def f(
    rule: str,
    sev: Severity,
    comp: str | None,
    conf: float = 1.0,
    inert: bool = False,
    tags: list[str] | None = None,
) -> Finding:
    return Finding(
        rule_id=rule,
        title="t",
        severity=sev,
        confidence=conf,
        message="m",
        component_id=comp,
        location=None,
        inert=inert,
        fingerprint=rule,
        tags=tags or [],
    )


def test_no_findings() -> None:
    r = score([], COMPONENTS, COMPLETE)
    assert (r.score, r.severity, r.verdict) == (0, Severity.LOW, Verdict.SAFE)


def test_high_on_hook() -> None:
    r = score([f("HK4", Severity.HIGH, "hook")], COMPONENTS, COMPLETE)
    assert (r.score, r.severity, r.verdict) == (38, Severity.MEDIUM, Verdict.CAUTION)


def test_repeats_halve() -> None:
    two = [f("TG1", Severity.MEDIUM, "skill")] * 2
    assert score(two, COMPONENTS, COMPLETE).score == 15
    assert score(two, COMPONENTS, COMPLETE).verdict == Verdict.SAFE
    assert score([f("TG1", Severity.MEDIUM, "skill")] * 3, COMPONENTS, COMPLETE).score == 18


def test_active_critical_forces_do_not_install() -> None:
    r = score([f("PJ1", Severity.CRITICAL, "doc", conf=0.5)], COMPONENTS, COMPLETE)
    assert (r.score, r.verdict) == (13, Verdict.DO_NOT_INSTALL)
    assert "active CRITICAL finding: PJ1" in r.reasons


def test_inert_critical_does_not_force() -> None:
    r = score([f("PJ1", Severity.CRITICAL, "doc", conf=0.5, inert=True)], COMPONENTS, COMPLETE)
    assert r.verdict == Verdict.SAFE


def test_capped_at_100() -> None:
    six = [f(f"CA{i}", Severity.HIGH, "script") for i in range(6)]
    r = score(six, COMPONENTS, COMPLETE)
    assert (r.score, r.severity, r.verdict) == (100, Severity.CRITICAL, Verdict.DO_NOT_INSTALL)


def test_note_about_unloaded_component_is_not_amplified() -> None:
    # CX4 points at a hook no target loads: it scores like inert content, not like a hook.
    note = f("CX4", Severity.LOW, "hook", tags=["unloaded"])
    assert score([note], COMPONENTS, COMPLETE).score == 3


def test_stdio_mcp_multiplier() -> None:
    assert score([f("MC1", Severity.HIGH, "mcp")], COMPONENTS, COMPLETE).score == 33


def test_incomplete_turns_safe_into_caution() -> None:
    inc = AnalysisCompleteness(
        complete=False, coverage=0.5, issues=[CompletenessIssue(reason="file_count_limit")]
    )
    r = score([], COMPONENTS, inc)
    assert r.verdict == Verdict.CAUTION
    assert "scan incomplete" in r.reasons


@pytest.mark.parametrize(
    ("findings", "expected_score", "verdict"),
    [
        ([f("A1", Severity.MEDIUM, "skill"), f("A2", Severity.MEDIUM, "skill")], 20, Verdict.SAFE),
        ([f("A1", Severity.HIGH, "skill", conf=0.84)], 21, Verdict.CAUTION),
        ([f("A1", Severity.HIGH, "skill"), f("A2", Severity.HIGH, "skill")], 50, Verdict.CAUTION),
        (
            [
                f("A1", Severity.HIGH, "skill"),
                f("A2", Severity.HIGH, "skill"),
                f("A3", Severity.MEDIUM, "skill", conf=0.1),
            ],
            51,
            Verdict.DO_NOT_INSTALL,
        ),
    ],
)
def test_boundaries(findings: list[Finding], expected_score: int, verdict: Verdict) -> None:
    r = score(findings, COMPONENTS, COMPLETE)
    assert (r.score, r.verdict) == (expected_score, verdict)


def _f(sev: Severity, tags: list[str], rule: str = "X1") -> Finding:
    return Finding(
        rule_id=rule,
        title="t",
        severity=sev,
        confidence=1.0,
        message="m",
        component_id=None,
        location=None,
        tags=tags,
        fingerprint="fp",
    )


def test_unconfirmed_counts_half() -> None:
    assert score([_f(Severity.HIGH, ["llm-unconfirmed"])], {}, COMPLETE).score == 13


def test_unconfirmed_critical_counts_full() -> None:
    r = score([_f(Severity.CRITICAL, ["llm-unconfirmed"])], {}, COMPLETE)
    assert r.score == 50 and r.verdict == Verdict.DO_NOT_INSTALL


def test_floor_never_safe() -> None:
    from pluginspector.scoring.score import apply_llm_floor

    static = score([_f(Severity.HIGH, [])], {}, COMPLETE)
    final = score([_f(Severity.HIGH, ["llm-unconfirmed"])], {}, COMPLETE)
    assert static.verdict == Verdict.CAUTION and final.verdict == Verdict.SAFE
    out = apply_llm_floor(static, final, disputed=1)
    assert out.verdict == Verdict.CAUTION
    assert "LLM review cannot clear a static verdict" in out.reasons


def test_floor_notes_lower_verdict() -> None:
    from pluginspector.scoring.score import apply_llm_floor

    static = score([_f(Severity.HIGH, [], r) for r in ("X1", "X2", "X3")], {}, COMPLETE)
    assert static.verdict == Verdict.DO_NOT_INSTALL
    final = score([_f(Severity.HIGH, ["llm-unconfirmed"])], {}, COMPLETE)
    out = apply_llm_floor(static, final, disputed=3)
    assert "LLM review disputed 3 findings" in out.reasons
