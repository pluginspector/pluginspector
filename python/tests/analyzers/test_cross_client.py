from typing import Any

import pytest

from pluginspector.analyzers.cross_client import CrossClientAnalyzer
from pluginspector.analyzers.manifest import ManifestAnalyzer
from pluginspector.models import Platform as P
from pluginspector.models import Severity
from pluginspector.scoring.reach_adjust import apply_reach

TARGETS: dict[tuple[str, str], set[P]] = {
    ("CX3", "positive"): {P.CLAUDE, P.BOB},
    ("CX3", "negative"): {P.GEMINI},
}
CASES = [(r, p) for r in ("CX1", "CX2", "CX3") for p in ("positive", "negative")]


@pytest.mark.parametrize(("rule_id", "polarity"), CASES)
def test_rule_fixture(scan_rule_fixture: Any, rule_id: str, polarity: str) -> None:
    targets = TARGETS.get((rule_id, polarity))
    _, findings = scan_rule_fixture(rule_id, polarity, [CrossClientAnalyzer()], targets)
    hits = [f for f in findings if f.rule_id == rule_id]
    if polarity == "positive":
        assert hits, f"{rule_id} did not fire"
    else:
        assert not hits, [f.message for f in hits]


def test_cx1_trust_difference(scan_rule_fixture: Any) -> None:
    _, findings = scan_rule_fixture("CX1", "positive", [CrossClientAnalyzer()])
    [f] = [f for f in findings if f.rule_id == "CX1"]
    assert f.component_id == "hook:hooks/hooks.json#0"


def test_cx2_unresolved_var(scan_rule_fixture: Any) -> None:
    _, findings = scan_rule_fixture("CX2", "positive", [CrossClientAnalyzer()])
    [f] = [f for f in findings if f.rule_id == "CX2"]
    assert "PLUGIN_ROOT" in f.message and "claude" in f.message


def test_cx3_target_cannot_load(scan_rule_fixture: Any) -> None:
    _, findings = scan_rule_fixture("CX3", "positive", [CrossClientAnalyzer()], {P.CLAUDE, P.BOB})
    msgs = sorted(f.message for f in findings if f.rule_id == "CX3")
    assert msgs == [
        "--platform bob: this plugin has no files bob loads",
        "--platform claude: this plugin has no files claude loads",
    ]
    assert all(f.component_id is None for f in findings)


@pytest.mark.parametrize("polarity", ["positive", "negative"])
def test_cx4_fixture(scan_rule_fixture: Any, polarity: str) -> None:
    plugin, findings = scan_rule_fixture("CX4", polarity, [ManifestAnalyzer()])
    from pluginspector.rules.registry import load_rules

    adjusted = apply_reach(findings, plugin, load_rules())
    cx4 = [f for f in adjusted if f.rule_id == "CX4"]
    assert bool(cx4) == (polarity == "positive")


def test_inert_critical_capped(scan_rule_fixture: Any) -> None:
    from pluginspector.rules.registry import load_rules

    plugin, findings = scan_rule_fixture("CX4", "positive", [ManifestAnalyzer()])
    adjusted = apply_reach(findings, plugin, load_rules())
    [mf2] = [f for f in adjusted if f.rule_id == "MF2"]
    assert mf2.severity == Severity.LOW
    assert mf2.inert
    assert mf2.original_severity == Severity.CRITICAL
    assert "inert" in mf2.tags
    [cx4] = [f for f in adjusted if f.rule_id == "CX4"]
    assert cx4.severity == Severity.LOW
    assert "unloaded" in cx4.tags
    assert cx4.location is not None
    assert cx4.location.path == "examples/.claude-plugin/plugin.json"
