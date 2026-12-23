"""--jobs N: the same report, scanned in parallel worker processes."""

import json
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from pluginspector.cli import main

TESTS = Path(__file__).resolve().parent
SYNTHETIC = TESTS / "corpus" / "synthetic"
MARKETPLACE = TESTS / "fixtures" / "marketplaces"


def _stable(doc: dict[str, Any]) -> dict[str, Any]:
    doc.pop("generated_at")
    for pr in doc["plugins"]:
        pr["plugin"]["provenance"].pop("fetched_at")
    return doc


def _scan(target: Path, *extra: str) -> dict[str, Any]:
    r = CliRunner().invoke(main, ["scan", str(target), "--format", "json", *extra])
    assert r.exit_code in (0, 1), r.output
    return _stable(json.loads(r.stdout))


def test_jobs_same_report() -> None:
    serial = _scan(SYNTHETIC, "--recursive", "--jobs", "1")
    parallel = _scan(SYNTHETIC, "--recursive", "--jobs", "3")
    assert len(serial["plugins"]) > 20
    assert parallel == serial


def test_jobs_same_report_for_a_marketplace() -> None:
    market = next(p for p in sorted(MARKETPLACE.iterdir()) if (p / ".claude-plugin").is_dir())
    assert _scan(market, "--jobs", "2") == _scan(market)


def test_jobs_with_llm_is_usage_error() -> None:
    r = CliRunner().invoke(
        main, ["scan", str(SYNTHETIC), "--recursive", "--jobs", "2", "--llm-provider", "ollama"]
    )
    assert r.exit_code == 2
    assert "use --jobs 1 with --llm-provider" in r.output


def test_jobs_uses_worker_processes(monkeypatch: Any) -> None:
    import pluginspector.engine as engine

    seen: list[int] = []
    real = engine._run_pool

    def spy(items: Any, options: Any) -> Any:
        seen.append(len(items))
        return real(items, options)

    monkeypatch.setattr(engine, "_run_pool", spy)
    _scan(SYNTHETIC, "--recursive", "--jobs", "2")
    assert seen and seen[0] > 20
