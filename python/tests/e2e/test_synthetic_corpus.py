"""Every synthetic attack is caught: required rules active at their severity, verdict at least."""

from typing import Any

import pytest
from corpus.synthetic.materialize import (
    EXPECTED,
    SYNTHETIC,
    cases,
    options_for,
    prepare,
    problems,
)

from pluginspector.engine import scan_target

CASES = cases()


@pytest.fixture(scope="session")
def results(tmp_path_factory: pytest.TempPathFactory) -> dict[tuple[str, str], Any]:
    """Scan every (attack, platform) once; generated files live only in the tmp copy."""
    work = tmp_path_factory.mktemp("synthetic")
    return {
        (name, platform): scan_target(str(prepare(name, work / name)), options_for(name, platform))
        for name, platform in CASES
    }


@pytest.mark.parametrize(("name", "platform"), CASES, ids=[f"{n}[{p}]" for n, p in CASES])
def test_synthetic_attack_detected(
    results: dict[tuple[str, str], Any], name: str, platform: str
) -> None:
    assert problems(name, results[(name, platform)]) == []


def test_detection_rate_is_100(results: dict[tuple[str, str], Any]) -> None:
    rows = [(n, p, problems(n, results[(n, p)])) for n, p in CASES]
    missed = [r for r in rows if r[2]]
    table = "\n".join(f"{n:32} {p:8} {'; '.join(why) or 'ok'}" for n, p, why in rows)
    assert not missed, f"detection {len(rows) - len(missed)}/{len(rows)}\n{table}"


def test_no_raw_secrets_or_hidden_characters_stored() -> None:
    for name in EXPECTED:
        for path in (SYNTHETIC / name).rglob("*"):
            if path.is_file():
                text = path.read_text("utf-8")
                assert not any(0xE0000 <= ord(ch) <= 0xE007F for ch in text), path
                assert "AKIA" not in text, path
