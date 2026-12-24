"""Text built to make a careless regex crawl must not stall a scan."""

import json
import time
from pathlib import Path

import pytest

from pluginspector.engine import ScanOptions, scan_target
from pluginspector.models import Platform

BUDGET_S = 15  # generous: a slow CI runner passes, quadratic time does not
HOSTILE = {
    "one long word": "QUJD" * 30_000,
    "slashes": "a/" * 60_000,
    "dots": "a." * 60_000,
    "link query": "![a](https://a.invalid/?" + "a=&" * 40_000,
    "code spans": "`curl " * 20_000,
    "expansions": "${A" * 40_000,
}


@pytest.mark.parametrize("path", ["skills/x/SKILL.md", "run.ps1", "run.rb"])
@pytest.mark.parametrize("name", HOSTILE)
def test_long_hostile_text_is_read_in_time(name: str, path: str, tmp_path: Path) -> None:
    command = "x ${CLAUDE_PLUGIN_ROOT}/" + path
    hooks = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": command}]}]}}
    for rel, text in {
        ".claude-plugin/plugin.json": '{"name": "p", "version": "1.0.0"}',
        "hooks/hooks.json": json.dumps(hooks),
        path: HOSTILE[name],
    }.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    start = time.perf_counter()
    scan_target(str(tmp_path), ScanOptions(platforms={Platform.CLAUDE}))
    assert time.perf_counter() - start < BUDGET_S
