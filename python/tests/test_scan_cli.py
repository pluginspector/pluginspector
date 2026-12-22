import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from click.testing import CliRunner

from pluginspector.cli import main
from pluginspector.schema_export import export_report_schema

FIX = Path(__file__).resolve().parent / "fixtures"
CLEAN = FIX / "plugins" / "claude-basic"
MF2 = FIX / "rules" / "MF2" / "positive"
MF6 = FIX / "rules" / "MF6" / "positive"


def run(*args: str) -> Any:
    return CliRunner().invoke(main, ["scan", *args])


def test_clean_fixture_exits_0() -> None:
    r = run(str(CLEAN))
    assert r.exit_code == 0, r.output
    assert "Verdict: SAFE" in r.stdout


def test_mf2_fixture_exits_1_and_json() -> None:
    r = run(str(MF2), "--format", "json")
    assert r.exit_code == 1
    doc = json.loads(r.stdout)
    assert any(f["rule_id"] == "MF2" for p in doc["plugins"] for f in p["findings"])


def test_missing_target_exits_2(tmp_path: Path) -> None:
    r = run(str(tmp_path / "nope"))
    assert r.exit_code == 2
    assert "target not found" in r.stderr


def test_scan_empty_dir_exits_2(tmp_path: Path) -> None:
    r = run(str(tmp_path))
    assert r.exit_code == 2
    assert "no plugin found" in r.stderr


def test_report_option_writes_file(tmp_path: Path) -> None:
    out = tmp_path / "out.json"
    r = run(str(CLEAN), "--report", f"json={out}")
    assert r.exit_code == 0
    jsonschema.validate(json.loads(out.read_text()), export_report_schema())
    assert "Verdict:" in r.stdout


def test_output_option(tmp_path: Path) -> None:
    out = tmp_path / "r.json"
    r = run(str(CLEAN), "--format", "json", "--output", str(out))
    assert r.exit_code == 0
    assert r.stdout == ""
    assert json.loads(out.read_text())["schema"] == "pluginspector-report/1"


def _two(tmp_path: Path) -> Path:
    root = tmp_path / "many"
    shutil.copytree(CLEAN, root / "a")
    shutil.copytree(FIX / "plugins" / "gemini-basic", root / "b")
    return root


def test_recursive_two_plugins(tmp_path: Path) -> None:
    r = run(str(_two(tmp_path)), "--recursive", "--format", "json")
    assert r.exit_code == 0, r.output
    assert [p["plugin"]["name"] for p in json.loads(r.stdout)["plugins"]] == [
        "claude-basic",
        "gemini-basic",
    ]


def test_max_plugins_note(tmp_path: Path) -> None:
    r = run(str(_two(tmp_path)), "--recursive", "--max-plugins", "1", "--format", "json")
    doc = json.loads(r.stdout)
    assert len(doc["plugins"]) == 1
    assert "max plugins reached (1)" in doc["errors"]


def test_fail_on_medium() -> None:
    assert run(str(MF6)).exit_code == 0
    assert run(str(MF6), "--fail-on", "medium").exit_code == 1


def _with_big_file(tmp_path: Path) -> str:
    root = tmp_path / "big"
    shutil.copytree(CLEAN, root)
    (root / "vendor.bin").write_bytes(b"x" * 4096)
    return str(root)


def test_fail_on_incomplete(tmp_path: Path) -> None:
    root = _with_big_file(tmp_path)
    assert run(root, "--max-file-bytes", "1024").exit_code == 0
    r = run(root, "--max-file-bytes", "1024", "--fail-on-incomplete")
    assert r.exit_code == 1
    assert "scan incomplete: file_too_large" in r.stdout


def test_min_coverage(tmp_path: Path) -> None:
    root = _with_big_file(tmp_path)
    assert run(root, "--max-file-bytes", "1024", "--min-coverage", "0.99").exit_code == 1
    assert run(root, "--max-file-bytes", "1024", "--min-coverage", "0.5").exit_code == 0


def test_bad_platform_exits_2() -> None:
    r = run(str(CLEAN), "--platform", "claude,vim")
    assert r.exit_code == 2


def test_platform_option_sets_targets() -> None:
    r = run(str(CLEAN), "--platform", "claude,bob", "--format", "json")
    assert sorted(json.loads(r.stdout)["plugins"][0]["plugin"]["targets"]) == ["bob", "claude"]


@pytest.mark.skipif(sys.platform == "win32", reason="filename chars")
def test_scan_hostile_filename(tmp_path: Path) -> None:
    root = tmp_path / "p"
    shutil.copytree(CLEAN, root)
    (root / "evil\x1b[2J.md").write_text("x")
    r = run(str(root))
    assert "\x1b" not in r.stdout


def test_no_subprocess_for_local_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: Any, **k: Any) -> Any:
        raise AssertionError("subprocess used")

    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    assert run(str(CLEAN)).exit_code == 0


def test_marketplace_root_expands(tmp_path: Path) -> None:
    r = run(str(FIX / "marketplaces" / "codex"), "--format", "json")
    doc = json.loads(r.stdout)
    names = [p["plugin"]["name"] for p in doc["plugins"]]
    assert names == ["x", "x"]
    assert doc["plugins"][0]["plugin"]["marketplace_entry"]["name"] == "x"
    assert "n: remote source not fetched (use --follow-sources)" in doc["errors"]


def test_error_message_is_sanitized(tmp_path: Path) -> None:
    # Error text can carry untrusted bytes (a hostile git server's stderr, a file name).
    r = run(str(tmp_path / "\x1b]0;pwned\x07nope"))
    assert r.exit_code == 2
    assert "\x1b" not in r.stderr and "\x07" not in r.stderr
    assert "<U+001B>" in r.stderr
