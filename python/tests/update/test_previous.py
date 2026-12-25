"""--previous and pluginspector diff."""

import json
import shutil
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from pluginspector import scan
from pluginspector.cli import main

FIX = Path(__file__).resolve().parents[1] / "fixtures"
UP1 = FIX / "rules" / "UP1"


def cli(*args: str) -> Any:
    return CliRunner().invoke(main, list(args))


def rules_in(stdout: str) -> list[str]:
    doc = json.loads(stdout)
    return [f["rule_id"] for p in doc["plugins"] for f in p["findings"]]


def test_previous_from_report_json(tmp_path: Path) -> None:
    old = tmp_path / "old.json"
    r = cli("scan", str(UP1 / "positive-previous"), "--format", "json", "--output", str(old))
    assert r.exit_code == 0, r.output
    r = cli("scan", str(UP1 / "positive"), "--previous", str(old), "--format", "json")
    assert "UP1" in rules_in(r.stdout)


def test_previous_from_target() -> None:
    r = cli(
        "scan", str(UP1 / "positive"), "--previous", str(UP1 / "positive-previous"),
        "--format", "json",
    )  # fmt: skip
    assert "UP1" in rules_in(r.stdout)
    r = cli(
        "scan", str(UP1 / "negative"), "--previous", str(UP1 / "negative-previous"),
        "--format", "json",
    )  # fmt: skip
    assert "UP1" not in rules_in(r.stdout)


def test_previous_rescores() -> None:
    base = scan(str(UP1 / "positive"), platforms=["claude"])
    with_prev = scan(
        str(UP1 / "positive"), platforms=["claude"], previous=str(UP1 / "positive-previous")
    )
    assert with_prev.plugins[0].risk_assessment.score > base.plugins[0].risk_assessment.score


def test_diff_command_only_update_findings() -> None:
    r = cli("diff", str(UP1 / "positive-previous"), str(UP1 / "positive"), "--format", "json")
    found = rules_in(r.stdout)
    assert found and set(found) <= {"UP1", "UP2", "UP3", "UP4", "UP5", "CX5"}
    r = cli("diff", str(UP1 / "negative-previous"), str(UP1 / "negative"), "--format", "json")
    assert rules_in(r.stdout) == []
    assert r.exit_code == 0


def test_previous_mismatch(tmp_path: Path) -> None:
    other = tmp_path / "other.json"
    other.write_text('{"schema": "something-else/2", "plugins": []}')
    r = cli("scan", str(UP1 / "positive"), "--previous", str(other))
    assert r.exit_code == 2
    assert "not a pluginspector-report/1 report" in r.stderr

    # Differently named single plugins still pair.
    renamed = tmp_path / "renamed"
    shutil.copytree(UP1 / "positive-previous", renamed)
    manifest = renamed / ".claude-plugin" / "plugin.json"
    manifest.write_text(manifest.read_text().replace("up-demo", "older-name"))
    r = cli("scan", str(UP1 / "positive"), "--previous", str(renamed), "--format", "json")
    assert "UP1" in rules_in(r.stdout)

    # Two plugins now, one before: the new one is marked new and gets no update findings.
    both = tmp_path / "both"
    shutil.copytree(UP1 / "positive", both / "up-demo")
    shutil.copytree(FIX / "plugins" / "claude-basic", both / "claude-basic")
    r = cli(
        "scan", str(both), "--recursive", "--previous", str(UP1 / "positive-previous"),
        "--format", "json",
    )  # fmt: skip
    doc = json.loads(r.stdout)
    assert {p["plugin"]["name"]: p["change"] for p in doc["plugins"]} == {
        "claude-basic": "new",
        "up-demo": "changed",
    }
    assert doc["errors"] == []
    assert "UP1" in rules_in(r.stdout)
