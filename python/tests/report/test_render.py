import io
import json
import os
from pathlib import Path

import jsonschema
from rich.console import Console

from pluginspector.analyzers.context import AnalysisContext
from pluginspector.analyzers.cross_client import CrossClientAnalyzer
from pluginspector.analyzers.manifest import ManifestAnalyzer
from pluginspector.analyzers.manifest_identity import IdentityAnalyzer
from pluginspector.analyzers.runner import run_analyzers
from pluginspector.ingest.target import ingest_target
from pluginspector.ir.build import build_plugin
from pluginspector.models import AnalysisCompleteness, Platform, PluginReport, Report
from pluginspector.reach.profiles import load_profiles
from pluginspector.report.build import build_report
from pluginspector.report.json_report import to_json
from pluginspector.report.terminal import render_terminal
from pluginspector.rules.registry import load_rules
from pluginspector.schema_export import export_report_schema
from pluginspector.scoring.card import build_card
from pluginspector.scoring.reach_adjust import apply_reach
from pluginspector.scoring.score import score

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "plugins"
GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "claude-basic.terminal.txt"


def _report(root: Path, tmp_path: Path, name: str | None = None) -> Report:
    profiles, rules = load_profiles(), load_rules()
    plugin, _ = build_plugin(ingest_target(str(root), tmp_path / "w"), profiles, {Platform.CLAUDE})
    if name is not None:
        plugin.name = name
    ctx = AnalysisContext(root=root, rules=rules, profiles=profiles, read_text=lambda p: None)
    analyzers = [ManifestAnalyzer(), IdentityAnalyzer(), CrossClientAnalyzer()]
    findings, _ = run_analyzers(plugin, analyzers, ctx)
    findings = apply_reach(findings, plugin, rules)
    done = AnalysisCompleteness(complete=True, coverage=1.0, issues=[])
    risk = score(findings, {c.id: c for c in plugin.components}, done)
    pr = PluginReport(
        plugin=plugin,
        findings=findings,
        risk_assessment=risk,
        capability_card=build_card(plugin),
        analysis_completeness=done,
    )
    return build_report(str(root), [pr], [])


def _render(r: Report) -> str:
    buf = io.StringIO()
    render_terminal(r, Console(file=buf, color_system=None, width=120))
    return buf.getvalue()


def test_json_validates_against_schema(tmp_path: Path) -> None:
    r = _report(FIXTURES / "claude-basic", tmp_path)
    doc = json.loads(to_json(r))
    jsonschema.validate(doc, export_report_schema())
    assert doc["schema"] == "pluginspector-report/1"
    assert to_json(r).endswith("}\n")


def test_terminal_output_has_no_raw_escape(tmp_path: Path) -> None:
    out = _render(_report(FIXTURES / "claude-basic", tmp_path, name="x\x1b]0;pwned\x07"))
    assert "\x1b" not in out and "\x07" not in out
    assert "x<U+001B>]0;pwned<U+0007>" in out


def test_terminal_does_not_interpret_markup(tmp_path: Path) -> None:
    out = _render(_report(FIXTURES / "claude-basic", tmp_path, name="[bold red]boom[/]"))
    assert "[bold red]boom[/]" in out


def test_terminal_golden(tmp_path: Path) -> None:
    out = _render(_report(FIXTURES / "claude-basic", tmp_path))
    if os.environ.get("PLUGINSPECTOR_UPDATE_GOLDEN"):
        GOLDEN.write_text(out, encoding="utf-8")
    assert out == GOLDEN.read_text(encoding="utf-8")
