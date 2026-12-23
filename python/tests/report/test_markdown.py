import os
import re
from pathlib import Path

from click.testing import CliRunner

from pluginspector import __version__
from pluginspector.cli import main
from pluginspector.engine import ScanOptions, scan_target
from pluginspector.models import Finding, Location, Severity
from pluginspector.report.markdown import to_markdown

TESTS = Path(__file__).resolve().parents[1]
FIXTURES = TESTS / "fixtures" / "plugins"
GOLDEN = TESTS / "golden" / "claude-basic.md"


def _normalize(text: str, root: Path) -> str:
    # Only the tool's own version: fixture plugins can share the version number.
    text = text.replace(str(root), "<root>")
    return text.replace(f"PluginSpector {__version__}", "PluginSpector <version>")


def test_markdown_golden() -> None:
    root = FIXTURES / "claude-basic"
    result = CliRunner().invoke(main, ["scan", str(root), "--format", "markdown"])
    got = _normalize(result.stdout, root)
    if os.environ.get("PLUGINSPECTOR_UPDATE_GOLDEN") == "1":
        GOLDEN.write_text(got, encoding="utf-8")
    assert got == GOLDEN.read_text(encoding="utf-8")


def test_markdown_structure() -> None:
    report = scan_target(str(FIXTURES / "claude-basic"), ScanOptions())
    md = to_markdown(report)
    pr = report.plugins[0]
    assert f"## {pr.plugin.name} {pr.plugin.version}" in md
    assert re.search(
        r"\*\*Verdict: (SAFE|CAUTION|DO NOT INSTALL)\*\* · score \d+/100 · targets: ", md
    )
    assert "### What it can do" in md and "### Findings" in md


def test_markdown_escapes_html() -> None:
    report = scan_target(str(FIXTURES / "claude-basic"), ScanOptions())
    pr = report.plugins[0]
    pr.findings.append(
        Finding(
            rule_id="PJ1",
            title="t",
            severity=Severity.HIGH,
            confidence=1.0,
            message="<script>alert(1)</script> | `x`",
            component_id=None,
            location=Location(path="a<b>.md", start_line=3),
            fingerprint="f",
        )
    )
    md = to_markdown(report)
    assert "<script>" not in md and "&lt;script&gt;" in md
    assert "a&lt;b&gt;.md:3" in md


def test_markdown_inert_in_details() -> None:
    report = scan_target(str(FIXTURES / "claude-basic"), ScanOptions())
    pr = report.plugins[0]
    pr.findings.append(
        Finding(
            rule_id="HK1",
            title="t",
            severity=Severity.LOW,
            original_severity=Severity.HIGH,
            confidence=1.0,
            message="not loaded",
            component_id=None,
            location=None,
            inert=True,
            fingerprint="g",
        )
    )
    md = to_markdown(report)
    head, _, inert = md.partition(
        "<details><summary>Inert (not loaded by the target clients)</summary>"
    )
    assert "not loaded" in inert and "not loaded" not in head
