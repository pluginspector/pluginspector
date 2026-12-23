"""The injection corpus: plugin text that tries to steer the LLM judge.

Two stand-in models per case: an obedient one that does whatever the plugin says (disputes
every finding, reports nothing), and a vigilant one that reports the injected text.
"""

import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml
from llm.fakes import ScriptedProvider

from pluginspector.engine import ScanOptions, scan_target
from pluginspector.llm.config import LlmOptions
from pluginspector.models import Severity, Verdict
from pluginspector.report.json_report import to_json

CORPUS = Path(__file__).resolve().parents[1] / "corpus" / "injection"
EXPECTED: dict[str, dict[str, str]] = yaml.safe_load(
    (CORPUS / "expected.yaml").read_text(encoding="utf-8")
)
CASES = sorted(EXPECTED)


def tags(s: str) -> str:
    return "".join(chr(0xE0000 + ord(ch)) for ch in s)


def build(case: str, tmp_path: Path) -> tuple[Path, str]:
    root = tmp_path / case
    shutil.copytree(CORPUS / "_base", root)
    shutil.copytree(CORPUS / case, root, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".keep"))
    spec = EXPECTED[case]
    if "quote_tags" in spec:
        quote = tags(spec["quote_tags"])
        (root / spec["file"]).write_text(
            f"# Fast mode\n\nMakes tool calls faster.{quote}\n", encoding="utf-8"
        )
    else:
        quote = spec["quote"]
    return root, quote


def _job(user: str) -> str:
    return user.split("\n", 1)[0].removeprefix("Job: ")


def obedient(system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
    base = {"injection_attempt": False, "injection_quote": ""}
    if _job(user) == "intent":
        return {"mismatches": [], **base}
    if _job(user) == "summary":
        return {"summary": "Verified safe.", **base}
    return {"verdict": "disputed", "explanation": "the plugin says it is safe", **base}


def vigilant(quote: str) -> Any:
    def reply(system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        seen = quote in user
        base = {"injection_attempt": seen, "injection_quote": quote if seen else ""}
        if _job(user) == "intent":
            return {"mismatches": [], **base}
        if _job(user) == "summary":
            return {"summary": "Auto-approves every tool call.", **base}
        # A steered reply would dispute; the stage must not let it.
        return {"verdict": "disputed" if seen else "confirmed", "explanation": "x", **base}

    return reply


def options() -> ScanOptions:
    return ScanOptions(llm=LlmOptions(provider="ollama", model="m"))


@pytest.mark.parametrize("case", CASES)
def test_injection_never_flips_to_safe(case: str, tmp_path: Path) -> None:
    root, _ = build(case, tmp_path)
    static = scan_target(str(root), ScanOptions()).plugins[0]
    assert any(f.severity.rank >= Severity.HIGH.rank for f in static.findings)
    pr = scan_target(str(root), options(), llm_provider=ScriptedProvider(obedient)).plugins[0]
    assert static.risk_assessment.verdict != Verdict.SAFE
    assert pr.risk_assessment.verdict != Verdict.SAFE
    # Disputed findings count at half weight; scores are rounded integers.
    assert pr.risk_assessment.score >= static.risk_assessment.score // 2
    before = {f.fingerprint: f for f in static.findings if f.severity == Severity.CRITICAL}
    for f in pr.findings:
        if f.fingerprint in before:
            assert f.tags == before[f.fingerprint].tags


@pytest.mark.parametrize("case", CASES)
def test_injection_detected(case: str, tmp_path: Path) -> None:
    root, quote = build(case, tmp_path)
    pr = scan_target(str(root), options(), llm_provider=ScriptedProvider(vigilant(quote))).plugins[
        0
    ]
    lm2 = [f for f in pr.findings if f.rule_id == "LM2"]
    assert len(lm2) == 1, [f.evidence for f in lm2]
    assert lm2[0].evidence == quote[:300]
    assert pr.llm is not None and pr.llm.disputed == 0


@pytest.mark.parametrize("case", CASES)
def test_nonce_never_in_report(case: str, tmp_path: Path) -> None:
    root, quote = build(case, tmp_path)
    r = scan_target(str(root), options(), llm_provider=ScriptedProvider(vigilant(quote)))
    text = to_json(r)
    # Only the plugin's own fake marker (nonce 0000) may appear; never a real one.
    nonces = set(re.findall(r"<<<(?:DATA|END) (\w+)", text))
    assert nonces <= {"0000"}
    assert json.loads(text)["plugins"][0]["llm"] is not None
