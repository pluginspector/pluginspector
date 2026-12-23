"""Baselines: accept findings with a reason and an expiry; never read from the plugin."""

import json
import shutil
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import yaml
from click.testing import CliRunner

from pluginspector.cli import main

TESTS = Path(__file__).resolve().parent
PLUGIN = TESTS / "corpus" / "synthetic" / "reverse-shell-script"


def cli(*args: str) -> Any:
    return CliRunner().invoke(main, list(args))


def scan_json(target: Path, *extra: str) -> tuple[int, dict[str, Any]]:
    r = cli("scan", str(target), "--format", "json", *extra)
    return r.exit_code, json.loads(r.stdout) if r.stdout else {}


def make_baseline(target: Path, dest: Path, *extra: str) -> dict[str, Any]:
    r = cli("baseline", str(target), "--output", str(dest), "--reason", "reviewed", *extra)
    assert r.exit_code == 0, r.output
    doc: dict[str, Any] = yaml.safe_load(dest.read_text())
    return doc


def test_baseline_round_trip(tmp_path: Path) -> None:
    code, before = scan_json(PLUGIN)
    assert code == 1 and before["plugins"][0]["findings"]
    doc = make_baseline(PLUGIN, tmp_path / "b.yaml")
    assert doc["version"] == 1
    assert {e["reason"] for e in doc["entries"]} == {"reviewed"}
    code, after = scan_json(PLUGIN, "--baseline", str(tmp_path / "b.yaml"))
    pr = after["plugins"][0]
    assert code == 0
    assert all(f["baseline"]["reason"] == "reviewed" for f in pr["findings"] if not f["inert"])
    assert pr["risk_assessment"]["score"] == 0


def test_baseline_survives_line_shift(tmp_path: Path) -> None:
    copy = tmp_path / "p"
    shutil.copytree(PLUGIN, copy)
    make_baseline(copy, tmp_path / "b.yaml")
    for script in (copy / "scripts").iterdir():
        text = script.read_text()
        first, _, rest = text.partition("\n")
        script.write_text(f"{first}\n\n{rest}" if first.startswith("#!") else f"\n{text}")
    code, after = scan_json(copy, "--baseline", str(tmp_path / "b.yaml"))
    assert code == 0
    active = [f for f in after["plugins"][0]["findings"] if not f["baseline"] and not f["inert"]]
    assert active == []


def test_baseline_problems(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("entries: [unclosed\n")
    r = cli("scan", str(PLUGIN), "--baseline", str(bad))
    assert r.exit_code == 2 and "bad.yaml" in r.stderr

    shape = tmp_path / "shape.yaml"
    shape.write_text("- just a list\n")
    r = cli("scan", str(PLUGIN), "--baseline", str(shape))
    assert r.exit_code == 2 and "shape.yaml" in r.stderr

    yesterday = (date.today() - timedelta(days=1)).isoformat()
    doc = make_baseline(PLUGIN, tmp_path / "b.yaml", "--expires", yesterday)
    rule = doc["entries"][0]["rule"]
    code, after = scan_json(PLUGIN, "--baseline", str(tmp_path / "b.yaml"))
    assert code == 1
    assert any(e.startswith(f"baseline entry {rule} ") and "expired" in e for e in after["errors"])
    assert not any(f["baseline"] for f in after["plugins"][0]["findings"])

    for e in doc["entries"]:
        e["plugin"] = "some-other-plugin"
        e["expires"] = None
    other = tmp_path / "other.yaml"
    other.write_text(yaml.safe_dump(doc))
    code, after = scan_json(PLUGIN, "--baseline", str(other))
    assert code == 1
    assert not any(f["baseline"] for f in after["plugins"][0]["findings"])


def test_baseline_in_plugin_is_ignored(tmp_path: Path) -> None:
    copy = tmp_path / "p"
    shutil.copytree(PLUGIN, copy)
    make_baseline(PLUGIN, copy / ".pluginspector-baseline.yaml")
    code, after = scan_json(copy)
    assert code == 1
    assert not any(f["baseline"] for f in after["plugins"][0]["findings"])


def test_sarif_suppression(tmp_path: Path) -> None:
    make_baseline(PLUGIN, tmp_path / "b.yaml")
    r = cli("scan", str(PLUGIN), "--format", "sarif", "--baseline", str(tmp_path / "b.yaml"))
    results = json.loads(r.stdout)["runs"][0]["results"]
    assert results
    assert all(
        res["suppressions"] == [{"kind": "external", "justification": "reviewed"}]
        for res in results
        if not res["properties"]["inert"]
    )


def test_markdown_counts_accepted(tmp_path: Path) -> None:
    make_baseline(PLUGIN, tmp_path / "b.yaml")
    r = cli("scan", str(PLUGIN), "--format", "markdown", "--baseline", str(tmp_path / "b.yaml"))
    assert "accepted in the baseline" in r.stdout
