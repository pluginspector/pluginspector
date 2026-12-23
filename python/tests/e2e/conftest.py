"""Shared state for the end-to-end tests: the public corpus is scanned once per session."""

from pathlib import Path

import pytest

from pluginspector.engine import ScanOptions, scan_target
from pluginspector.ingest.errors import NoPluginFound
from pluginspector.models import Report

CACHE = Path(__file__).resolve().parent.parent / "corpus" / ".cache"
REPOS = sorted(p for p in CACHE.glob("*") if p.is_dir()) if CACHE.is_dir() else []


@pytest.fixture(scope="session")
def corpus_reports() -> dict[str, Report | NoPluginFound]:
    """Every fetched repo scanned with auto-detected targets: repo name -> report (or the error)."""
    out: dict[str, Report | NoPluginFound] = {}
    for repo in REPOS:
        try:
            out[repo.name] = scan_target(str(repo), ScanOptions(max_plugins=1000))
        except NoPluginFound as exc:
            out[repo.name] = exc
    return out
