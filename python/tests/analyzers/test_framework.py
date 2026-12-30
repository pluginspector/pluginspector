from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

import pytest

from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.analyzers.runner import run_analyzers
from pluginspector.models import (
    Component,
    ComponentKind,
    Finding,
    Location,
    Platform,
    Plugin,
    Provenance,
    Reach,
    Severity,
)
from pluginspector.reach.profiles import load_profiles
from pluginspector.rules.registry import load_rules

RULES = load_rules()
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "rules"


def _plugin() -> Plugin:
    return Plugin(
        id="x",
        name="x",
        version=None,
        targets={Platform.CLAUDE},
        targets_auto_detected=False,
        platforms_found=set(),
        manifests=[],
        components=[],
        files=[],
        provenance=Provenance(source=".", kind="dir", fetched_at=datetime.now(UTC)),
    )


def _ctx() -> AnalysisContext:
    return AnalysisContext(
        root=Path("."), rules=RULES, profiles=load_profiles(), read_text=lambda p: None
    )


class Boom:
    name = "boom"
    rule_ids = ("MF1",)

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        raise RuntimeError("kaput")


class Sneaky:
    name = "sneaky"
    rule_ids = ("MF1",)

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        yield make_finding(ctx.rules["MF2"], message="m", component=None, location=None)
        yield make_finding(ctx.rules["MF1"], message="ok", component=None, location=None)


def test_catalog_loads_and_ids_valid() -> None:
    assert {"MF1", "MF7", "CX4", "HK2"} <= set(RULES)
    assert RULES["MF2"].severity == Severity.CRITICAL
    assert RULES["MF1"].status == "active"
    assert RULES["HK2"].status == "active"


def test_active_rules_match_registered_analyzers() -> None:
    # A rule is active exactly when a registered analyzer (or the reach step, CX4, or the
    # optional LLM stage, LM1/LM2, or the update comparison, UP1-UP5/CX5) emits it.
    from pluginspector.engine import analyzers
    from pluginspector.follow import LINK_RULE_IDS
    from pluginspector.llm.jobs import LLM_RULE_IDS
    from pluginspector.update.compare import UPDATE_RULE_IDS

    implemented = {rid for a in analyzers() for rid in a.rule_ids} | {
        "CX4",
        *LLM_RULE_IDS,
        *UPDATE_RULE_IDS,
        *LINK_RULE_IDS,
    }
    active = {r for r in RULES if RULES[r].status == "active"}
    assert active == implemented


def test_duplicate_id_rejected(tmp_path: Path) -> None:
    entry = (
        "- {id: MF1, title: t, category: manifest, severity: low, status: active, "
        "platforms: all, component_kinds: all, rationale: r, remediation: m, owasp: [], "
        "references: []}\n"
    )
    (tmp_path / "c.yaml").write_text(entry * 2)
    with pytest.raises(ValueError, match="duplicate"):
        load_rules(tmp_path / "c.yaml")


def test_bad_id_rejected(tmp_path: Path) -> None:
    (tmp_path / "c.yaml").write_text(
        "- {id: mf1, title: t, category: manifest, severity: low, status: active, "
        "platforms: all, component_kinds: all, rationale: r, remediation: m, owasp: [], "
        "references: []}\n"
    )
    with pytest.raises(ValueError):
        load_rules(tmp_path / "c.yaml")


def test_analyzer_error_recorded() -> None:
    findings, issues = run_analyzers(_plugin(), [Boom()], _ctx())
    assert findings == []
    assert [(i.reason, i.analyzer) for i in issues] == [("analyzer_error", "boom")]
    assert "kaput" in (issues[0].detail or "")


def test_undeclared_rule_dropped() -> None:
    findings, issues = run_analyzers(_plugin(), [Sneaky()], _ctx())
    assert [f.rule_id for f in findings] == ["MF1"]
    assert [(i.reason, i.analyzer) for i in issues] == [("undeclared_rule", "sneaky")]


def test_fingerprint_stable() -> None:
    loc = Location(path="a.json", start_line=3)
    a = make_finding(RULES["MF1"], message="x", component=None, location=loc, evidence="e")
    b = make_finding(RULES["MF1"], message="y", component=None, location=loc, evidence="e")
    assert a.fingerprint == b.fingerprint
    assert len(a.fingerprint) == 16


def test_make_finding_copies_reach_and_truncates() -> None:
    comp = Component(
        id="hook:h#0",
        kind=ComponentKind.HOOK,
        name="h",
        location=Location(path="h"),
        loaded_by={Platform.CLAUDE: Reach.AUTO_RUN},
    )
    f = make_finding(RULES["MF1"], message="m", component=comp, location=None, evidence="x" * 500)
    assert f.component_id == "hook:h#0"
    assert f.loaded_by == {Platform.CLAUDE: Reach.AUTO_RUN}
    assert f.severity == Severity.MEDIUM
    assert len(f.evidence or "") == 300
    assert f.location == comp.location


def test_every_active_rule_has_fixtures() -> None:
    for rid, rule in RULES.items():
        if rule.status == "active":
            assert (FIXTURES / rid / "positive").is_dir(), rid
            assert (FIXTURES / rid / "negative").is_dir(), rid


def test_enrich_runs_before_any_analyzer() -> None:
    order: list[str] = []

    class Reader:
        name = "reader"
        rule_ids = ("MF1",)

        def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
            order.append("reader.run")
            return []

    class Writer:
        name = "writer"
        rule_ids = ("MF1",)

        def enrich(self, plugin: Plugin, ctx: AnalysisContext) -> None:
            order.append("writer.enrich")

        def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
            order.append("writer.run")
            return []

    class BadEnrich(Writer):
        name = "bad"

        def enrich(self, plugin: Plugin, ctx: AnalysisContext) -> None:
            raise RuntimeError("enrich failed")

    _, issues = run_analyzers(_plugin(), [Reader(), Writer(), BadEnrich()], _ctx())
    assert order[:2] == ["writer.enrich", "reader.run"]
    assert [(i.reason, i.analyzer) for i in issues] == [("analyzer_error", "bad")]
