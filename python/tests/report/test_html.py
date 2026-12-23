"""The HTML report: one self-contained file a marketplace reviewer can open, print or attach."""

from __future__ import annotations

import os
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest
from click.testing import CliRunner

from pluginspector import __version__
from pluginspector.cli import main
from pluginspector.engine import ScanOptions, scan_target
from pluginspector.models import Finding, Location, Report, Severity
from pluginspector.report.html import to_html

TESTS = Path(__file__).resolve().parents[1]
FIXTURES = TESTS / "fixtures" / "plugins"
GOLDEN = TESTS / "golden"
CASES = [
    "bob-basic",
    "claude-basic",
    "codex-basic",
    "copilot-legacy",
    "copilot-portable",
    "gemini-basic",
    "multi-client",
]
HOSTILE = "</script><img src=x onerror=alert(1)>\"'javascript:{{7*7}}"


class _Collect(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.attrs: list[tuple[str, str]] = []
        self.head: list[tuple[str, dict[str, str]]] = []
        self._in_head = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        values = {k: v or "" for k, v in attrs}
        self.attrs += list(values.items())
        if tag == "head":
            self._in_head = True
        elif self._in_head:
            self.head.append((tag, values))

    def handle_endtag(self, tag: str) -> None:
        if tag == "head":
            self._in_head = False


def _parse(text: str) -> _Collect:
    p = _Collect()
    p.feed(text)
    return p


def _report(name: str = "claude-basic") -> Report:
    return scan_target(str(FIXTURES / name), ScanOptions())


def _hostile_report() -> Report:
    report = _report()
    pr = report.plugins[0]
    pr.plugin.name = HOSTILE
    pr.plugin.version = HOSTILE
    pr.capability_card.network.append(f"https://x.invalid/{HOSTILE}")
    pr.capability_card.runs_automatically.append(f"hook: {HOSTILE}")
    pr.findings.append(
        Finding(
            rule_id="PJ1",
            title="t",
            severity=Severity.HIGH,
            confidence=1.0,
            message=HOSTILE,
            component_id=None,
            location=Location(path=f"a{HOSTILE}.md", start_line=3),
            fingerprint="f",
        )
    )
    report.errors.append(HOSTILE)
    return report


def test_html_escapes_plugin_data() -> None:
    out = to_html(_hostile_report())
    parsed = _parse(out)
    assert "script" not in parsed.tags and "img" not in parsed.tags
    assert "<script" not in out.lower() and "<img" not in out
    for name, value in parsed.attrs:
        assert "onerror" not in name and "onerror" not in value, (name, value)
        assert "javascript:" not in value.lower(), (name, value)
    assert "&lt;/script&gt;" in out


def test_html_is_self_contained() -> None:
    out = to_html(_hostile_report())
    parsed = _parse(out)
    for name, value in parsed.attrs:
        if name in ("href", "src", "action", "srcset"):
            assert not re.match(r"\s*(https?:)?//", value), (name, value)
            assert value.startswith("#"), (name, value)
    assert not re.search(r"url\(\s*['\"]?(https?:)?//", out)
    first_tag, first = parsed.head[0]
    assert first_tag == "meta" and first.get("http-equiv") == "Content-Security-Policy"
    assert "default-src 'none'" in first["content"]


def test_html_plugin_data_only_in_text() -> None:
    # Attributes come from the report's structure (indexes, severities), never its text.
    out = to_html(_hostile_report())
    for name, value in _parse(out).attrs:
        if name in ("id", "href"):
            assert re.fullmatch(r"#?[a-z0-9-]+", value), (name, value)


def test_html_sections_in_order() -> None:
    out = to_html(_report())
    order = [
        out.index(marker) for marker in ('class="stamp', "What it can do", "Findings", "<footer")
    ]
    assert order == sorted(order)


def test_html_findings_grouped_with_inert_closed() -> None:
    report = _report("multi-client")
    out = to_html(report)
    assert "<details" in out or not any(f.inert for pr in report.plugins for f in pr.findings)
    assert "<details open" not in out


def _normalize(text: str, root: Path) -> str:
    # Only the tool's own version: fixture plugins can share the version number.
    text = text.replace(str(root), "<root>")
    text = text.replace(f"PluginSpector {__version__}", "PluginSpector <version>")
    return re.sub(r'<time datetime="[^"]+">[^<]+</time>', "<time>", text)


@pytest.mark.parametrize("case", CASES)
def test_html_golden(case: str) -> None:
    root = FIXTURES / case
    result = CliRunner().invoke(main, ["scan", str(root), "--format", "html"])
    got = _normalize(result.stdout, root)
    golden = GOLDEN / f"{case}.html"
    if os.environ.get("PLUGINSPECTOR_UPDATE_GOLDEN") == "1":
        golden.write_text(got, encoding="utf-8")
    assert got == golden.read_text(encoding="utf-8")


def test_cli_report_html(tmp_path: Path) -> None:
    out = tmp_path / "out.html"
    r = CliRunner().invoke(
        main, ["scan", str(FIXTURES / "claude-basic"), "--report", f"html={out}"]
    )
    assert r.exit_code in (0, 1), r.output
    assert out.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
