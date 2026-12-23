"""UP1–UP5 and CX5: what a new version adds compared with the approved one."""

from pathlib import Path

import pytest

from pluginspector import scan
from pluginspector.models import PluginReport
from pluginspector.rules.registry import load_rules
from pluginspector.update.compare import UPDATE_RULE_IDS, compare

RULES = load_rules()
FIX = Path(__file__).resolve().parents[1] / "fixtures" / "rules"
CASES = [(r, p) for r in UPDATE_RULE_IDS for p in ("positive", "negative")]
PLATFORMS = {"CX5": ["gemini"]}


def _report(path: Path, rule_id: str) -> PluginReport:
    [pr] = scan(str(path), platforms=PLATFORMS.get(rule_id, ["claude"])).plugins
    return pr


def _compare(rule_id: str, polarity: str) -> list[str]:
    old = _report(FIX / rule_id / f"{polarity}-previous", rule_id)
    new = _report(FIX / rule_id / polarity, rule_id)
    return [f.rule_id for f in compare(old, new, RULES)]


@pytest.mark.parametrize(("rule_id", "polarity"), CASES)
def test_rule_fixture(rule_id: str, polarity: str) -> None:
    hits = [r for r in _compare(rule_id, polarity) if r == rule_id]
    if polarity == "positive":
        assert hits, f"{rule_id} did not fire"
    else:
        assert not hits


def test_up3_evidence_shows_change() -> None:
    old = _report(FIX / "UP3" / "positive-previous", "UP3")
    new = _report(FIX / "UP3" / "positive", "UP3")
    [f] = [f for f in compare(old, new, RULES) if f.rule_id == "UP3"]
    assert f.evidence == "https://mcp.example.invalid/v1 → https://mcp.example.invalid/v2"
    assert "update" in f.tags


def test_same_report_no_findings() -> None:
    for rule_id in UPDATE_RULE_IDS:
        r = _report(FIX / rule_id / "positive", rule_id)
        assert compare(r, r, RULES) == []


def test_copilot_agent_tools_widened(tmp_path: Path) -> None:
    def agent(d: Path, tools: str | None) -> Path:
        (d / "com.github.copilot" / "agents").mkdir(parents=True)
        (d / "plugin.json").write_text(
            '{"$schema": "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",'
            ' "name": "a", "version": "1.0.0", "description": "d"}'
        )
        front = f"tools: {tools}\n" if tools else ""
        (d / "com.github.copilot" / "agents" / "r.agent.md").write_text(
            f"---\nname: r\ndescription: Reviews code.\n{front}---\n\nReview the diff.\n"
        )
        return d

    old = agent(tmp_path / "old", "['read']")
    wider = agent(tmp_path / "wider", "['read', 'shell']")
    none = agent(tmp_path / "none", None)
    o = scan(str(old), platforms=["copilot"]).plugins[0]
    for path, word in ((wider, "shell"), (none, "removed")):
        n = scan(str(path), platforms=["copilot"]).plugins[0]
        [f] = [f for f in compare(o, n, RULES) if f.rule_id == "CX5"]
        assert word in f.message
