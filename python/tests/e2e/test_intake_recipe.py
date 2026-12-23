"""examples/marketplace-intake: the gate a marketplace runs on every plugin PR."""

import json
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from pluginspector.cli import main

SAMPLE = Path(__file__).resolve().parents[3] / "examples" / "marketplace-intake" / "sample"
GATE = ["--fail-on", "high", "--fail-on-incomplete"]


def cli(*args: str) -> Any:
    return CliRunner().invoke(main, list(args))


def test_intake_gate(tmp_path: Path) -> None:
    approved = tmp_path / "approved.json"
    # v1 passes the gate; its report is what the maintainers approve and keep.
    r = cli("scan", str(SAMPLE / "v1"), *GATE, "--format", "json", "--output", str(approved))
    assert r.exit_code == 0, r.output
    doc = json.loads(approved.read_text())
    assert sorted(p["plugin"]["name"] for p in doc["plugins"]) == ["format-on-save", "team-notes"]

    # v2 adds a hook to one plugin: the update-risk rule fails the gate.
    r = cli("scan", str(SAMPLE / "v2"), *GATE, "--previous", str(approved), "--format", "json")
    assert r.exit_code == 1
    findings = {
        p["plugin"]["name"]: [f["rule_id"] for f in p["findings"]]
        for p in json.loads(r.stdout)["plugins"]
    }
    assert "UP1" in findings["format-on-save"]
    assert not any(rid.startswith("UP") for rid in findings["team-notes"])

    # After review, the maintainers accept the new hook in a baseline: the gate passes.
    baseline = tmp_path / "baseline.yaml"
    r = cli(
        "baseline", str(SAMPLE / "v2"), "--previous", str(approved),
        "--output", str(baseline), "--reason", "formatter hook reviewed",
    )  # fmt: skip
    assert r.exit_code == 0, r.output
    r = cli(
        "scan", str(SAMPLE / "v2"), *GATE, "--previous", str(approved), "--baseline", str(baseline)
    )
    assert r.exit_code == 0, r.output


def test_workflow_uses_the_gate() -> None:
    text = (SAMPLE.parent / "workflow.yml").read_text()
    for needle in (
        "fail-on: high",
        "fail-on-incomplete: true",
        "previous: approved/pluginspector.json",
    ):
        assert needle in text
