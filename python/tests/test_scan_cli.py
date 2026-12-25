import json
import os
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
    assert "SAFE  claude-basic 1.0.0" in r.stdout
    assert r.stdout.count("Check passed (exit 0)") == 1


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
    assert "Check passed" in r.stdout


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
    assert names == ["x", "x", "n"]  # "n" is listed but not fetched: reported, not scanned
    assert doc["plugins"][0]["plugin"]["marketplace_entry"]["name"] == "x"
    assert "n: remote source not fetched (use --follow-sources)" in doc["errors"]
    unfetched = doc["plugins"][2]
    assert unfetched["analysis_completeness"]["coverage"] == 0.0
    assert unfetched["risk_assessment"]["verdict"] != "SAFE"


def test_error_message_is_sanitized(tmp_path: Path) -> None:
    # Error text can carry untrusted bytes (a hostile git server's stderr, a file name).
    r = run(str(tmp_path / "\x1b]0;pwned\x07nope"))
    assert r.exit_code == 2
    assert "\x1b" not in r.stderr and "\x07" not in r.stderr
    assert "<U+001B>" in r.stderr


SU1 = FIX / "rules" / "SU1" / "positive"
OSV_DB = Path(__file__).resolve().parent / "data" / "osv"

_AUDIT = """
import json, sys
events = []
def hook(name, args):
    if name in ("socket.connect", "socket.getaddrinfo", "socket.gethostbyname"):
        events.append(name)
sys.addaudithook(hook)
from pluginspector.engine import ScanOptions, scan_target
report = scan_target(sys.argv[1], ScanOptions())
print(json.dumps({"events": events, "check": report.plugins[0].dependencies.check}))
"""


def test_no_network_without_online(tmp_path: Path) -> None:
    env = {k: v for k, v in os.environ.items() if k != "PLUGINSPECTOR_OSV_DB_PATH"}
    env["XDG_CACHE_HOME"] = str(tmp_path)
    out = subprocess.run(
        [sys.executable, "-I", "-c", _AUDIT, str(SU1)],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    result = json.loads(out.stdout)
    assert result == {"events": [], "check": "skipped"}


def test_scan_osv_db_flags_su1() -> None:
    r = run(str(SU1), "--osv-db", str(OSV_DB), "--format", "json")
    assert r.exit_code == 0, r.output  # one high finding: CAUTION
    [plugin] = json.loads(r.stdout)["plugins"]
    su1 = [f for f in plugin["findings"] if f["rule_id"] == "SU1"]
    assert su1 and "lodash@4.17.20 has GHSA-35jh-r3h4-6jhm" in su1[0]["message"]
    assert "fixed in 4.17.21" in su1[0]["message"]
    assert plugin["dependencies"]["check"] == "offline"


def test_osv_db_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PLUGINSPECTOR_OSV_DB_PATH", str(OSV_DB))
    r = run(str(SU1), "--format", "json")
    [plugin] = json.loads(r.stdout)["plugins"]
    assert any(f["rule_id"] == "SU1" for f in plugin["findings"])


def test_dependencies_line_when_not_checked() -> None:
    r = run(str(SU1))
    assert "dependencies: 1 package (1 at an exact version)." in r.stdout
    assert "Not checked for known vulnerabilities (use --online or --osv-db)." in r.stdout
    md = run(str(SU1), "--format", "markdown")
    assert "Not checked for known vulnerabilities (use --online or --osv-db)." in md.stdout


def test_dependencies_line_when_checked_offline() -> None:
    r = run(str(SU1), "--osv-db", str(OSV_DB))
    assert "checked against an offline OSV snapshot: 1 with known vulnerabilities." in r.stdout


@pytest.mark.network
def test_scan_online_live(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    r = run(str(SU1), "--online", "--format", "json")
    [plugin] = json.loads(r.stdout)["plugins"]
    assert plugin["dependencies"]["check"] == "online"
    assert any(f["rule_id"] == "SU1" for f in plugin["findings"]), plugin["analysis_completeness"]


def test_inspect_flag_is_documented() -> None:
    r = CliRunner().invoke(main, ["scan", "--help"])
    assert "--inspect-dependencies" in r.stdout
    assert "_inspect-worker" not in CliRunner().invoke(main, ["--help"]).stdout


def test_no_llm_and_provider_conflict() -> None:
    r = run(str(CLEAN), "--no-llm", "--llm-provider", "ollama")
    assert r.exit_code == 2
    assert "choose --no-llm or --llm-provider" in r.output


def test_default_scan_has_no_llm() -> None:
    r = run(str(CLEAN), "--format", "json")
    assert r.exit_code == 0, r.output
    doc = json.loads(r.stdout)
    assert all(p.get("llm") is None and p.get("llm_usage") is None for p in doc["plugins"])
