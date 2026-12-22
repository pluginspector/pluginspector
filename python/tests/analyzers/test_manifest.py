import sys
from typing import Any

import pytest

from pluginspector.analyzers.manifest import ManifestAnalyzer

CASES = [(r, p) for r in ("MF1", "MF2", "MF6") for p in ("positive", "negative")]


@pytest.mark.parametrize(("rule_id", "polarity"), CASES)
def test_rule_fixture(scan_rule_fixture: Any, rule_id: str, polarity: str) -> None:
    _, findings = scan_rule_fixture(rule_id, polarity, [ManifestAnalyzer()])
    hits = [f for f in findings if f.rule_id == rule_id]
    if polarity == "positive":
        assert hits, f"{rule_id} did not fire"
    else:
        assert not hits, [f.message for f in hits]


def test_mf1_message_has_json_path(scan_rule_fixture: Any) -> None:
    _, findings = scan_rule_fixture("MF1", "positive", [ManifestAnalyzer()])
    [f] = [f for f in findings if f.rule_id == "MF1"]
    assert "$.name" in f.message


def test_mf2_symlink_and_path_both_reported(scan_rule_fixture: Any) -> None:
    _, findings = scan_rule_fixture("MF2", "positive", [ManifestAnalyzer()])
    paths = {f.location.path for f in findings if f.rule_id == "MF2" and f.location}
    assert ".claude-plugin/plugin.json" in paths
    if sys.platform != "win32":
        assert "skills/x" in paths


def test_mf6_missing_is_medium(scan_rule_fixture: Any) -> None:
    _, findings = scan_rule_fixture("MF6", "positive", [ManifestAnalyzer()])
    assert [f.severity.value for f in findings if f.rule_id == "MF6"] == ["medium"]


def test_mf1_ignores_manifest_shaped_files_no_client_reads(scan_tree: Any) -> None:
    # Real case: skill evaluation files and test fixtures that look like manifests.
    plugin, findings = scan_tree(
        {
            ".claude-plugin/plugin.json": '{"name": "notion", "version": "1.0.0"}',
            "skills/s/evaluations/case.json": (
                '{"name": "Save Conversation", "version": "1.0.0", "description": "d",'
                ' "mcpServers": {}}'
            ),
        },
        [ManifestAnalyzer()],
    )
    kinds = {f.path: f.kind.value for f in plugin.files}
    assert kinds["skills/s/evaluations/case.json"].startswith("manifest"), kinds
    assert [f.message for f in findings if f.rule_id == "MF1"] == []


def test_mf6_resolves_client_path_variables(scan_tree: Any) -> None:
    # Real case: Gemini's ${/} path separator in contextFileName.
    _, findings = scan_tree(
        {
            "gemini-extension.json": (
                '{"name": "g", "version": "1.0.0", "contextFileName": "server${/}CONTEXT.md"}'
            ),
            "server/CONTEXT.md": "context",
        },
        [ManifestAnalyzer()],
    )
    assert [f.message for f in findings if f.rule_id == "MF6"] == []


BOB_INSTALLED = (
    '{"$schema": "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",'
    ' "name": "p", "version": "1.0.0", "description": "d",'
    ' "id": "783c9559-fb78-4cdb-9b95-b96449b1588b", "displayName": "P",'
    ' "category": "productivity", "disabled": false%s}'
)


def test_mf1_accepts_fields_bob_adds_at_install(scan_tree: Any) -> None:
    # Real case: Bob writes id, displayName, category and disabled into an installed plugin.json.
    _, findings = scan_tree({"plugin.json": BOB_INSTALLED % ""}, [ManifestAnalyzer()])
    assert [f.message for f in findings if f.rule_id == "MF1"] == []


def test_mf1_still_rejects_other_unknown_fields_in_a_bob_manifest(scan_tree: Any) -> None:
    _, findings = scan_tree(
        {"plugin.json": BOB_INSTALLED % ', "colour": "red"'}, [ManifestAnalyzer()]
    )
    [f] = [f for f in findings if f.rule_id == "MF1"]
    assert "'colour'" in f.message
    assert "displayName" not in f.message
