import json
from io import StringIO
from pathlib import Path

from rich.console import Console

from pluginspector.engine import ScanOptions, scan_target
from pluginspector.models import LlmReport, LlmUsage, Verdict
from pluginspector.report.markdown import to_markdown
from pluginspector.report.sarif import to_sarif
from pluginspector.report.terminal import render_terminal

PROSE = Path(__file__).resolve().parents[1] / "corpus" / "synthetic" / "prose-injection"
EVIL = "Fine.\x1b[31m red <script>alert(1)</script> [x](javascript:alert(1))"


def report() -> object:
    r = scan_target(str(PROSE), ScanOptions())
    pr = r.plugins[0]
    fp = pr.findings[0].fingerprint
    pr.findings[0].tags.append("llm-unconfirmed")
    pr.llm = LlmReport(
        summary=EVIL,
        confirmed=1,
        disputed=1,
        static_score=60,
        static_verdict=Verdict.DO_NOT_INSTALL,
        explanations={fp: EVIL},
    )
    pr.llm_usage = LlmUsage(
        provider="ollama", model="m", input_tokens=1, output_tokens=1, bytes_sent=1
    )
    return r


def test_llm_text_sanitized() -> None:
    r = report()
    buf = StringIO()
    render_terminal(r, Console(file=buf, color_system=None, width=200), details=True)  # type: ignore[arg-type]
    term = buf.getvalue()
    assert "\x1b" not in term
    assert "LLM review (ollama, m): 1 confirmed, 1 disputed" in term
    assert "llm-unconfirmed" in term
    md = to_markdown(r)  # type: ignore[arg-type]
    assert "### LLM review" in md
    assert "<script>" not in md and "&lt;script&gt;" in md
    assert "[x](javascript" not in md and "\\[x\\](javascript" in md  # escaped: plain text
    sarif = json.loads(to_sarif(r))  # type: ignore[arg-type]
    results = sarif["runs"][0]["results"]
    tagged = [x for x in results if "llm-unconfirmed" in x["properties"].get("tags", [])]
    assert len(tagged) == 1
    assert "\x1b" not in tagged[0]["properties"]["llmExplanation"]
