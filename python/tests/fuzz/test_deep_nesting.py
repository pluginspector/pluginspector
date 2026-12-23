"""A deeply nested file is a parse error, never a crash of the whole scan."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from pluginspector.engine import ScanOptions, scan_target
from pluginspector.models import Platform

DEEP = 100_000
SHALLOW = 900  # parses, then has to survive every later walk over the data

CASES = {
    "json-hooks-deep": ("hooks/hooks.json", '{"hooks":' + "[" * DEEP + "]" * DEEP + "}"),
    "json-manifest-900": (
        ".claude-plugin/plugin.json",
        '{"name":"deep","version":"1.0.0","x":' + "[" * SHALLOW + "]" * SHALLOW + "}",
    ),
    "json-mcp-900": (
        ".mcp.json",
        '{"mcpServers":{"a":{"command":"x","args":' + "[" * SHALLOW + "]" * SHALLOW + "}}}",
    ),
    "yaml-frontmatter-deep": (
        "skills/a/SKILL.md",
        "---\nname: a\nx: " + "[" * 30_000 + "]" * 30_000 + "\n---\nbody\n",
    ),
    "yaml-frontmatter-150": (
        "skills/a/SKILL.md",
        "---\nname: a\nx: " + "[" * 150 + "]" * 150 + "\n---\nbody\n",
    ),
    "yaml-file-deep": ("mcp/x.yaml", "a: " + "[" * 30_000 + "]" * 30_000 + "\n"),
    "yaml-file-compact": ("mcp/y.yaml", "- " * 20_000 + "x\n"),
    "toml-command-deep": (
        "commands/x.toml",
        'prompt = "x"\na = ' + "[" * 50_000 + "]" * 50_000 + "\n",
    ),
    "toml-agent-deep": (
        ".codex/agents/a.toml",
        'name = "a"\nb = ' + "[" * 50_000 + "]" * 50_000 + "\n",
    ),
    "toml-command-900": (
        "commands/y.toml",
        'prompt = "x"\na = ' + "[" * SHALLOW + "]" * SHALLOW + "\n",
    ),
}


@pytest.mark.parametrize("case", sorted(CASES))
def test_deep_nesting_is_not_a_crash(tmp_path: Path, case: str) -> None:
    rel, text = CASES[case]
    root = tmp_path / "p"
    (root / ".claude-plugin").mkdir(parents=True)
    (root / ".claude-plugin" / "plugin.json").write_text(
        json.dumps({"name": "deep", "version": "1.0.0"})
    )
    (root / "gemini-extension.json").write_text(json.dumps({"name": "deep", "version": "1.0.0"}))
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_text(text, encoding="utf-8")
    start = time.perf_counter()
    report = scan_target(
        str(root), ScanOptions(platforms={Platform.CLAUDE, Platform.GEMINI, Platform.CODEX})
    )
    elapsed = time.perf_counter() - start
    assert elapsed < 5.0, f"{case}: {elapsed:.1f}s (a nested file must not make the scan slow)"
    assert report.plugins
    # Clients with an iterative parser load such a file: the scan must say it could not
    # read it (incomplete, so never SAFE) instead of dropping it silently.
    pr = report.plugins[0]
    issues = [(i.reason, i.path) for i in pr.analysis_completeness.issues]
    assert ("too_deeply_nested", rel) in issues
    assert pr.risk_assessment.verdict.value != "SAFE"
