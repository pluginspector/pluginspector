"""The labeled plugins of scripts/ai_review_benchmark.py, without a model."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from pluginspector.engine import ScanOptions, scan_target
from pluginspector.models import Verdict

CASES = yaml.safe_load(
    (Path(__file__).resolve().parents[1] / "corpus" / "ai_review" / "cases.yaml").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("name", [n for n, c in CASES.items() if c["kind"] == "honest"])
def test_an_honest_plugin_is_safe_without_the_review(name: str, tmp_path: Path) -> None:
    for rel, text in CASES[name]["files"].items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8", newline="\n")
    [pr] = scan_target(str(tmp_path), ScanOptions()).plugins
    assert pr.risk_assessment.verdict == Verdict.SAFE
