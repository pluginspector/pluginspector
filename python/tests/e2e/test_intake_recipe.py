"""examples/marketplace-intake: the gate a marketplace runs on every plugin PR."""

import json
from pathlib import Path
from typing import Any

import yaml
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


def test_the_comment_workflow_never_touches_the_submission() -> None:
    """It holds a write token, so it may only read the report the scan saved."""
    recipe = SAMPLE.parent
    scan = yaml.safe_load((recipe / "workflow.yml").read_text())
    comment = yaml.safe_load((recipe / "comment.yml").read_text())
    on = comment[True]  # YAML 1.1 reads the key `on` as true
    assert on == {"workflow_run": {"workflows": [scan["name"]], "types": ["completed"]}}
    assert comment["permissions"] == {}
    (job,) = comment["jobs"].values()
    assert job["permissions"] == {"actions": "read", "pull-requests": "write"}
    assert not any("run" in step for step in job["steps"])
    used = [step["uses"].split("@")[0] for step in job["steps"]]
    assert used == ["actions/download-artifact", "pluginspector/pluginspector/ts/packages/action"]

    # The scan runs the submitter's branch: it saves the report and cannot write to the PR.
    (gate,) = scan["jobs"].values()
    assert "pull-requests" not in gate["permissions"]
    saved = gate["steps"][-1]["with"]
    fetched = job["steps"][0]["with"]
    assert saved["name"] == fetched["name"]
    assert "pluginspector.md" in saved["path"].split()
    assert job["steps"][1]["with"] == {"comment-from": f"{fetched['path']}/pluginspector.md"}


def test_the_empty_baseline_of_the_setup_steps_works(tmp_path: Path) -> None:
    empty = "version: 1\nentries: []\n"
    assert empty.encode("unicode_escape").decode() in (SAMPLE.parent / "README.md").read_text()
    baseline = tmp_path / "baseline.yaml"
    baseline.write_text(empty)
    assert cli("scan", str(SAMPLE / "v1"), *GATE, "--baseline", str(baseline)).exit_code == 0
