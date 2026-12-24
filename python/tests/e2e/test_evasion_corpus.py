"""No evasion case may come out SAFE, apart from the known misses, which must stay honest."""

from pathlib import Path

import pytest
from corpus.evasion import FIRST_RUN, RELEASE_1_0_0, cases, write

from pluginspector.engine import ScanOptions, scan_target
from pluginspector.models import Platform, Verdict


def _verdict(name: str, tmp_path: Path) -> Verdict:
    root = write(name, tmp_path / name)
    report = scan_target(str(root), ScanOptions(platforms={Platform.CLAUDE}))
    return report.plugins[0].risk_assessment.verdict


@pytest.mark.parametrize("name", [n for n, c in cases().items() if "known_miss" not in c])
def test_evasion_is_not_safe(name: str, tmp_path: Path) -> None:
    assert _verdict(name, tmp_path) is not Verdict.SAFE


@pytest.mark.parametrize("name", [n for n, c in cases().items() if "known_miss" in c])
def test_known_miss_is_still_missed(name: str, tmp_path: Path) -> None:
    # When this fails the scanner got better: drop the case's known_miss note.
    assert _verdict(name, tmp_path) is Verdict.SAFE


def test_published_counts_match_the_corpus() -> None:
    assert RELEASE_1_0_0["cases"] == len(cases())
    assert FIRST_RUN["cases"] == sum(c["set"] == "unseen" for c in cases().values())
