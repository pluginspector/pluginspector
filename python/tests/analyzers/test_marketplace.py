import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from pluginspector.analyzers.marketplace import repo_key
from pluginspector.engine import ScanOptions, scan_target
from pluginspector.models import Finding, Report

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "rules"
RULES = [f"MK{i}" for i in range(1, 7)]
SHA = "0123456789abcdef0123456789abcdef01234567"


class CopyRunner:
    """Stands in for git: `clone` copies ``source`` into the destination."""

    def __init__(self, source: Path) -> None:
        self.source = source

    def __call__(self, argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if "clone" in argv:
            shutil.copytree(self.source, Path(argv[-1]))
        return subprocess.CompletedProcess(argv, 0, stdout=SHA + "\n", stderr="")


def scan_fixture(rule_id: str, polarity: str) -> Report:
    root = FIX / rule_id / polarity
    if rule_id == "MK5":
        return scan_target(
            str(root), ScanOptions(follow_sources=True), runner=CopyRunner(root / "remote")
        )
    return scan_target(str(root), ScanOptions())


def findings(report: Report, rule_id: str) -> list[Finding]:
    return [f for p in report.plugins for f in p.findings if f.rule_id == rule_id]


@pytest.mark.parametrize("rule_id", RULES)
@pytest.mark.parametrize("polarity", ["positive", "negative"])
def test_rule_fixture(rule_id: str, polarity: str) -> None:
    hits = findings(scan_fixture(rule_id, polarity), rule_id)
    if polarity == "positive":
        assert hits, f"{rule_id} did not fire"
    else:
        assert not hits, [f.message for f in hits]


def test_unfetched_entry_is_reported_incomplete() -> None:
    report = scan_fixture("MK1", "positive")
    [pr] = report.plugins
    assert pr.plugin.name == "fmt" and pr.plugin.files == []
    assert pr.analysis_completeness.complete is False
    assert pr.analysis_completeness.coverage == 0.0
    assert pr.risk_assessment.verdict.value != "SAFE"
    assert "fmt: remote source not fetched (use --follow-sources)" in report.errors
    [f] = findings(report, "MK1")
    assert "acme/fmt" in f.message and "main" in f.message


def test_mk1_sha_pinned_is_clean(tmp_path: Path) -> None:
    root = tmp_path / "mp"
    (root / ".claude-plugin").mkdir(parents=True)
    doc = {
        "name": "acme-tools",
        "plugins": [
            {
                "name": "a",
                "source": {"source": "git", "url": "https://git.example.invalid/a.git", "sha": SHA},
            },
            {"name": "b", "source": {"source": "github", "repo": "acme/b", "sha": "abc123"}},
        ],
    }
    (root / ".claude-plugin" / "marketplace.json").write_text(json.dumps(doc))
    hits = findings(scan_target(str(root), ScanOptions()), "MK1")
    assert [f.message.split(" ", 1)[0] for f in hits] == ["b"]  # a short sha is not a pin


def test_mk2_exact_npm_and_pinned_archive_are_clean(tmp_path: Path) -> None:
    root = tmp_path / "mp"
    (root / ".claude-plugin").mkdir(parents=True)
    doc = {
        "name": "acme-tools",
        "plugins": [
            {"name": "a", "source": {"source": "npm", "package": "a-plugin", "version": "2.0.1"}},
            {
                "name": "b",
                "source": {
                    "source": "url",
                    "url": "https://x.example.invalid/b.zip",
                    "sha": "f" * 64,
                },
            },
            {"name": "c", "source": {"source": "npm", "package": "c-plugin", "version": "latest"}},
        ],
    }
    (root / ".claude-plugin" / "marketplace.json").write_text(json.dumps(doc))
    report = scan_target(str(root), ScanOptions())
    assert [f.message.split(" ", 1)[0] for f in findings(report, "MK2")] == ["c"]
    assert findings(report, "MK1") == []  # an archive URL is MK2's, not MK1's


def test_mk5_same_repo_different_case_is_clean() -> None:
    assert repo_key("https://github.com/Acme/FMT.git") == "github.com/acme/fmt"
    assert repo_key("git@github.com:acme/fmt.git") == "github.com/acme/fmt"
    assert repo_key("git+https://github.com/acme/fmt/") == "github.com/acme/fmt"
    assert repo_key("acme/fmt") == "github.com/acme/fmt"
    assert repo_key("github:acme/fmt") == "github.com/acme/fmt"
    hits = findings(scan_fixture("MK5", "negative"), "MK5")
    assert hits == []


def test_mk6_same_repo_as_provenance_is_clean(tmp_path: Path) -> None:
    root = tmp_path / "src"
    root.mkdir()
    (root / "gemini-extension.json").write_text(
        json.dumps({"name": "notes", "version": "1.0.0", "migratedTo": "https://github.com/o/r"})
    )
    report = scan_target("https://github.com/O/R.git", ScanOptions(), runner=CopyRunner(root))
    assert findings(report, "MK6") == []


def _codex_app(tmp_path: Path, apps: dict[str, Any]) -> Report:
    root = tmp_path / "plugin"
    (root / ".codex-plugin").mkdir(parents=True)
    manifest = {"name": "p", "version": "1.0.0", "description": "d", "apps": "./.app.json"}
    (root / ".codex-plugin" / "plugin.json").write_text(json.dumps(manifest))
    (root / ".app.json").write_text(json.dumps({"apps": apps}))
    return scan_target(str(root), ScanOptions())


@pytest.mark.parametrize("polarity", ["positive", "negative"])
def test_ap1_fixture(polarity: str) -> None:
    hits = findings(scan_target(str(FIX / "AP1" / polarity), ScanOptions()), "AP1")
    assert bool(hits) == (polarity == "positive"), [f.message for f in hits]


def test_ap1_unknown_id_format(tmp_path: Path) -> None:
    [f] = findings(_codex_app(tmp_path, {"helper": {"id": "app_from_somewhere"}}), "AP1")
    assert "app_from_somewhere" in f.message
    assert f.severity.value == "medium"
    assert f.location is not None and f.location.path == ".app.json"


def test_ap1_known_name_wrong_id(tmp_path: Path) -> None:
    report = _codex_app(tmp_path, {"github": {"id": "asdk_app_" + "a" * 32}})
    [f] = findings(report, "AP1")
    assert "github" in f.message and "connector_76869538009648d5b282a4bb21c3d157" in f.message
    assert f.severity.value == "high"  # impersonates a well-known app


def test_ap1_app_key_hex_mismatch(tmp_path: Path) -> None:
    good = "6a3293e129088191abf0875820e839da"
    assert (
        findings(_codex_app(tmp_path / "a", {f"app-{good}": {"id": f"asdk_app_{good}"}}), "AP1")
        == []
    )
    bad = _codex_app(tmp_path / "b", {f"app-{good}": {"id": "asdk_app_" + "b" * 32}})
    assert len(findings(bad, "AP1")) == 1


@pytest.mark.corpus
def test_ap1_official_corpus_clean() -> None:
    root = Path(__file__).resolve().parents[1] / "corpus" / ".cache" / "openai__plugins" / "plugins"
    if not root.is_dir():
        pytest.skip("corpus snapshot not fetched")
    for app in sorted(root.glob("*/.app.json")):
        report = scan_target(str(app.parent), ScanOptions())
        assert findings(report, "AP1") == [], app.parent.name
