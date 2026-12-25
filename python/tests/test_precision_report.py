"""scripts/precision_report.py: per-rule hit counts and verdict impact over a set of reports."""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType

from pluginspector.engine import ScanOptions, scan_target

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "precision_report.py"
SYNTHETIC = Path(__file__).resolve().parent / "corpus" / "synthetic"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("precision_report", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_rule_stats_counts_hits_and_verdict_impact() -> None:
    mod = _load()
    report = scan_target(str(SYNTHETIC / "agent-bypass"), ScanOptions())
    stats = mod.rule_stats(report.plugins)
    assert stats["note"].startswith("Upper bound on false positives")
    rules = stats["rules"]
    hit = next(iter(rules.values()))
    assert set(hit) == {"hits", "plugins_hit", "share_of_corpus", "verdict_impact"}
    assert all(r["plugins_hit"] == 1 and r["share_of_corpus"] == 1.0 for r in rules.values())
    # AG2 alone makes this plugin DO NOT INSTALL: dropping it changes the verdict.
    assert rules["AG2"]["verdict_impact"] == 1
    assert stats["plugins"] == 1


def test_script_writes_json(tmp_path: Path) -> None:
    out = tmp_path / "precision.json"
    r = subprocess.run(  # noqa: S603 - our own script, fixed arguments
        [sys.executable, str(SCRIPT), "--root", str(SYNTHETIC), "--out", str(out)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    data = json.loads(out.read_text())
    assert data["plugins"] >= 24
    assert "CX1" in data["rules"] or "HK1" in data["rules"]


def test_llm_precision_fields() -> None:
    from llm.fakes import ScriptedProvider

    from pluginspector.llm.config import LlmOptions

    def disputes(system: str, user: str, schema: dict[str, object]) -> dict[str, object]:
        base = {"injection_attempt": False, "injection_quote": ""}
        job = user.split("\n", 1)[0].removeprefix("Job: ")
        if job == "review":
            return {"problems": [], **base}
        if job == "intent":
            return {"mismatches": [], **base}
        if job == "summary":
            return {"summary": "s", **base}
        return {"verdict": "disputed", "explanation": "x", **base}

    mod = _load()
    opts = ScanOptions(llm=LlmOptions(provider="ollama", model="m"))
    plugins = [
        p
        for name in ("auto-approve", "agent-bypass")
        for p in scan_target(
            str(SYNTHETIC / name), opts, llm_provider=ScriptedProvider(disputes)
        ).plugins
    ]
    stats = mod.llm_stats(plugins)
    assert stats["plugins"] == 2
    assert stats["static_dni"] == 2
    assert 0 <= stats["llm_dni"] <= stats["static_dni"]
    hk4 = stats["per_rule"]["HK4"]
    assert hk4 == {"confirmed": 0, "disputed": 1}
