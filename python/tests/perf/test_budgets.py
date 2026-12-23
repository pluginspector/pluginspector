"""Performance budgets from the spec: 100-file plugin < 5 s; inventory of 50 plugins < 60 s.

Wall-clock tests: run with `make perf` (deselected by default; CI runs them on Linux only).
"""

from __future__ import annotations

import json
import shutil
import time
from pathlib import Path

import pytest

from perf.build import build_plugin
from pluginspector.api import inventory
from pluginspector.engine import ScanOptions, scan_target

pytestmark = pytest.mark.perf


def _warm_up(tmp_path: Path) -> None:
    # Imports, rule and profile loading happen once per process; the budget is for scanning.
    scan_target(str(build_plugin(tmp_path / "warm", files=7)), ScanOptions())


def test_100_file_plugin_under_5s(tmp_path: Path) -> None:
    _warm_up(tmp_path)
    root = build_plugin(tmp_path / "p", files=100)
    assert sum(1 for p in root.rglob("*") if p.is_file()) == 100
    start = time.perf_counter()
    report = scan_target(str(root), ScanOptions())
    elapsed = time.perf_counter() - start
    print(f"100-file plugin: {elapsed:.2f}s")
    assert report.plugins
    assert elapsed < 5.0, f"100-file plugin took {elapsed:.2f}s (budget 5 s)"


def _install(home: Path, template: Path, n: int) -> None:
    """``n`` copies spread over the five clients' install roots (n / 5 each)."""
    index: dict[str, list[dict[str, str]]] = {}
    for i in range(n):
        client = ("claude", "bob", "codex", "copilot", "gemini")[i % 5]
        name = f"perf{i}"
        dest = {
            "claude": home / f".claude/plugins/cache/mkt/{name}/1.0.0",
            "bob": home / f".bob/plugins/{name}",
            "codex": home / f".codex/plugins/cache/mkt/{name}",
            "copilot": home / f".copilot/installed-plugins/mkt/{name}",
            "gemini": home / f".gemini/extensions/{name}",
        }[client]
        shutil.copytree(template, dest)
        for manifest in dest.rglob("*.json"):
            if manifest.name in ("plugin.json", "gemini-extension.json"):
                doc = json.loads(manifest.read_text())
                manifest.write_text(json.dumps({**doc, "name": name}))
        if client == "claude":
            index[f"{name}@mkt"] = [{"installPath": str(dest), "version": "1.0.0"}]
    (home / ".claude/plugins/installed_plugins.json").write_text(
        json.dumps({"version": 2, "plugins": index})
    )


def test_inventory_of_50_plugins_under_60s(tmp_path: Path) -> None:
    _warm_up(tmp_path)
    template = build_plugin(tmp_path / "template", files=10)
    home, project = tmp_path / "home", tmp_path / "project"
    project.mkdir()
    _install(home, template, 50)
    start = time.perf_counter()
    report = inventory(None, project=project, home=home)
    elapsed = time.perf_counter() - start
    print(f"inventory of {len(report.plugins)} plugins: {elapsed:.2f}s")
    assert len(report.plugins) == 50, report.errors
    assert elapsed < 60.0, f"inventory of 50 plugins took {elapsed:.2f}s (budget 60 s)"
