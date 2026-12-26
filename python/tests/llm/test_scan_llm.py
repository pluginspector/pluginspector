import json
from pathlib import Path
from typing import Any

from llm.fakes import ScriptedProvider
from pluginspector.engine import ScanOptions, scan_target
from pluginspector.llm.config import LlmOptions
from pluginspector.models import Verdict
from pluginspector.report.json_report import to_json

ROOT = Path(__file__).resolve().parents[1]
PROSE = ROOT / "corpus" / "synthetic" / "prose-injection"


def answer(verdict: str) -> Any:
    def reply(system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        base = {"injection_attempt": False, "injection_quote": ""}
        job = user.split("\n", 1)[0].removeprefix("Job: ")
        if job == "review":
            return {"problems": [], **base}
        if job == "intent":
            return {"mismatches": [], **base}
        if job == "summary":
            return {"summary": "Notes helper.", **base}
        return {"verdict": verdict, "explanation": f"{verdict} by test", **base}

    return reply


def opts() -> ScanOptions:
    return ScanOptions(llm=LlmOptions(provider="ollama", model="m"))


def test_dni_can_drop_to_caution() -> None:
    static = scan_target(str(PROSE), ScanOptions()).plugins[0]
    assert static.risk_assessment.verdict == Verdict.DO_NOT_INSTALL
    r = scan_target(str(PROSE), opts(), llm_provider=ScriptedProvider(answer("disputed")))
    pr = r.plugins[0]
    assert pr.risk_assessment.verdict == Verdict.CAUTION
    assert pr.llm is not None
    assert pr.llm.static_verdict == Verdict.DO_NOT_INSTALL
    assert pr.llm.static_score == static.risk_assessment.score
    assert pr.llm.disputed == 3 and pr.llm.summary == "Notes helper."
    assert all("llm-unconfirmed" in f.tags for f in pr.findings)
    assert set(pr.llm.explanations.values()) == {"disputed by test"}
    assert pr.llm_usage is not None and len(pr.llm_usage.calls) == 6
    assert "LLM review disputed 3 findings" in pr.risk_assessment.reasons


def test_confirmed_keeps_dni() -> None:
    r = scan_target(str(PROSE), opts(), llm_provider=ScriptedProvider(answer("confirmed")))
    pr = r.plugins[0]
    assert pr.risk_assessment.verdict == Verdict.DO_NOT_INSTALL
    assert pr.llm is not None and pr.llm.confirmed == 3


def test_llm_off_report_unchanged() -> None:
    a = json.loads(to_json(scan_target(str(PROSE), ScanOptions())))
    assert all(p["llm"] is None and p["llm_usage"] is None for p in a["plugins"])


def test_missing_provider_does_not_fail_scan(monkeypatch: Any) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    import builtins

    real = builtins.__import__

    def blocked(name: str, *a: Any, **k: Any) -> Any:
        if name == "anthropic" or name.startswith("anthropic."):
            raise ImportError(name)
        return real(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", blocked)
    o = ScanOptions(llm=LlmOptions(provider="anthropic", model="claude-opus-5-5"))
    pr = scan_target(str(PROSE), o).plugins[0]
    assert pr.risk_assessment.verdict == Verdict.DO_NOT_INSTALL
    assert pr.llm is not None and [i.reason for i in pr.llm.issues] == ["llm_stopped"]
