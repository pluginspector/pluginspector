"""The atheris harness and its seed corpus stay runnable without atheris installed."""

from __future__ import annotations

from pathlib import Path

import pytest

from fuzz import atheris_main
from fuzz.targets import TARGETS

SEEDS = Path(__file__).parent / "seeds"


@pytest.mark.parametrize("name", sorted(TARGETS))
def test_seeds_run_through_targets(name: str) -> None:
    seeds = sorted((SEEDS / name).glob("*"))
    assert len(seeds) >= 2, f"{name}: at least two seeds"
    for seed in seeds:
        TARGETS[name](seed.read_bytes())


def test_harness_names_every_target() -> None:
    assert set(atheris_main.NAMES) == set(TARGETS)


def test_harness_rejects_unknown_target(capsys: pytest.CaptureFixture[str]) -> None:
    assert atheris_main.main(["atheris_main.py", "nope"]) == 2
    assert "jsonc" in capsys.readouterr().err
