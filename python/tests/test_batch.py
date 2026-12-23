"""pluginspector batch: a list of targets, one report each, resumable."""

import json
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from pluginspector.cli import main

TESTS = Path(__file__).resolve().parent
CLEAN = TESTS / "fixtures" / "plugins" / "claude-basic"
GEMINI = TESTS / "fixtures" / "plugins" / "gemini-basic"
BAD = TESTS / "corpus" / "synthetic" / "reverse-shell-script"


def batch(list_file: Path, out: Path, *extra: str) -> Any:
    return CliRunner().invoke(main, ["batch", str(list_file), "--output-dir", str(out), *extra])


def write_list(tmp_path: Path, *targets: Path | str) -> Path:
    f = tmp_path / "targets.txt"
    f.write_text("# plugins to review\n\n" + "\n".join(str(t) for t in targets) + "\n")
    return f


def summary(out: Path) -> dict[str, Any]:
    doc: dict[str, Any] = json.loads((out / "summary.json").read_text())
    return doc


def test_batch_runs_list(tmp_path: Path) -> None:
    out = tmp_path / "out"
    r = batch(write_list(tmp_path, CLEAN, GEMINI, BAD), out, "--jobs", "2")
    assert r.exit_code == 1, r.output
    doc = summary(out)
    assert doc["schema"] == "pluginspector-batch/1"
    assert [t["target"] for t in doc["targets"]] == [str(CLEAN), str(GEMINI), str(BAD)]
    assert [t["exit_code"] for t in doc["targets"]] == [0, 0, 1]
    assert doc["targets"][2]["verdicts"] == ["DO NOT INSTALL"]
    names = sorted(p.name for p in out.glob("*.json") if p.name != "summary.json")
    assert names[0].startswith("0003-") and names[2].startswith("0005-")
    for t in doc["targets"]:
        report = json.loads((out / t["report"]).read_text())
        assert report["schema"] == "pluginspector-report/1"


def test_batch_resumes(tmp_path: Path) -> None:
    out = tmp_path / "out"
    targets = write_list(tmp_path, CLEAN, GEMINI, BAD)
    batch(targets, out)
    files = {t["target"]: out / t["report"] for t in summary(out)["targets"]}
    files[str(CLEAN)].write_text('{"schema": "pluginspector-rep')  # half-written
    files[str(GEMINI)].unlink()
    kept = files[str(BAD)].stat().st_mtime_ns
    r = batch(targets, out)
    assert r.exit_code == 1
    assert files[str(BAD)].stat().st_mtime_ns == kept
    for path in files.values():
        json.loads(path.read_text())
    assert "2 scanned, 1 already done" in r.stderr
    assert not list(out.glob(".*.tmp"))


def test_batch_exit_code(tmp_path: Path) -> None:
    out = tmp_path / "out"
    r = batch(write_list(tmp_path, CLEAN, tmp_path / "missing"), out)
    assert r.exit_code == 2
    [err] = list(out.glob("*.error.txt"))
    assert err.name.startswith("0004-")
    entry = summary(out)["targets"][1]
    assert entry["report"] is None and entry["error"] and entry["exit_code"] == 2
