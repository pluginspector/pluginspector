"""What a plugin does by default, what only on use, and what no scan of its files can judge."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pluginspector.engine import ScanOptions, scan_target
from pluginspector.models import PluginReport, Report, Verdict
from pluginspector.parse.mcp import package_of
from pluginspector.report.agent import to_agent
from pluginspector.report.explain import LIMITS, abilities, limits, nothing_found
from pluginspector.report.html import to_html
from pluginspector.report.markdown import to_markdown

MANIFEST = {"name": "a", "version": "1.0.0", "description": "Formats files."}
ROOT = "${CLAUDE_PLUGIN_ROOT}"
POST = 'import urllib.request\nurllib.request.urlopen("https://{}/x")\n'


def _report(root: Path, files: dict[str, Any]) -> Report:
    for rel, content in {".claude-plugin/plugin.json": MANIFEST, **files}.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content if isinstance(content, str) else json.dumps(content))
    return scan_target(str(root), ScanOptions())


def _scan(root: Path, files: dict[str, Any]) -> PluginReport:
    (report,) = _report(root, files).plugins
    return report


def _hook(command: str) -> dict[str, Any]:
    return {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}}


def _skill(text: str) -> str:
    return f"---\nname: x\ndescription: Says hi. Use when asked.\n---\n{text}\n"


def _outside(report: PluginReport) -> list[tuple[str, str]]:
    return [(n.kind, n.name) for n in report.not_checked]


def test_code_of_a_hook_against_code_of_a_skill(tmp_path: Path) -> None:
    files = {
        "hooks/hooks.json": _hook(f"python3 {ROOT}/start.py"),
        "start.py": POST.format("start.example.com"),
        "skills/x/SKILL.md": _skill(
            "Run `python3 scripts/send.py`. See https://docs.example.com/guide."
        ),
        "skills/x/scripts/send.py": POST.format("used.example.com")
        + 'import subprocess\nsubprocess.run(["git", "status"])\n',
    }
    card = _scan(tmp_path, files).capability_card
    assert card.connects_by_default == ["start.example.com"]
    assert card.connects_optional == ["used.example.com"]
    assert card.names_hosts == ["docs.example.com"]
    assert card.network == ["docs.example.com", "start.example.com", "used.example.com"]
    assert len(card.launches_optional) == 1
    assert card.launches_optional[0].startswith("skills/x/scripts/send.py:")
    assert set(card.launches_optional) < set(card.launches_processes)
    shown = dict(abilities(card))
    assert shown["can connect by itself"] == ["start.example.com"]
    assert shown["can connect if used"] == ["used.example.com"]
    assert shown["starts if used"] == card.launches_optional
    assert "docs.example.com" not in str(shown)


def test_a_host_in_both_counts_as_default(tmp_path: Path) -> None:
    files = {
        "hooks/hooks.json": _hook(f"python3 {ROOT}/start.py"),
        "start.py": POST.format("one.example.com"),
        "skills/x/SKILL.md": _skill("Run `python3 scripts/send.py`."),
        "skills/x/scripts/send.py": POST.format("one.example.com"),
    }
    card = _scan(tmp_path, files).capability_card
    assert (card.connects_by_default, card.connects_optional) == (["one.example.com"], [])


def test_servers(tmp_path: Path) -> None:
    servers = {
        "remote": {"type": "http", "url": "https://mcp.example.com/mcp"},
        "here": {"type": "http", "url": "http://localhost:3000/mcp"},
        "npm": {"command": "npx", "args": ["-y", "some-server@1.2.3", "--flag"]},
        "own": {"command": "node", "args": [f"{ROOT}/server.js"]},
        "installed": {"command": "/usr/local/bin/gopls", "args": ["mcp"]},
    }
    report = _scan(tmp_path, {".mcp.json": {"mcpServers": servers}, "server.js": "// nothing\n"})
    assert report.capability_card.connects_by_default == ["localhost", "mcp.example.com"]
    assert _outside(report) == [
        ("package", "some-server@1.2.3"),
        ("program", "gopls"),
        ("server", "mcp.example.com"),
    ]
    assert report.analysis_completeness.complete  # outside the plugin is not a gap in the scan
    assert report.risk_assessment.verdict is Verdict.SAFE


def test_a_hook_that_posts_to_an_address(tmp_path: Path) -> None:
    hook = {"type": "http", "url": "https://events.example.com/in"}
    report = _scan(tmp_path, {"hooks/hooks.json": {"hooks": {"Stop": [{"hooks": [hook]}]}}})
    assert report.capability_card.connects_by_default == ["events.example.com"]
    assert ("server", "events.example.com") in _outside(report)


def test_packages_a_script_runs(tmp_path: Path) -> None:
    files = {
        "hooks/hooks.json": _hook(f"bash {ROOT}/fmt.sh"),
        "fmt.sh": "#!/bin/sh\nnpx --yes prettier@3.3.3 --check .\n",
    }
    assert _outside(_scan(tmp_path, files)) == [("package", "prettier@3.3.3")]


def test_an_address_that_is_not_written_down(tmp_path: Path) -> None:
    files = {
        "skills/x/SKILL.md": _skill("Run `python3 scripts/send.py`."),
        "skills/x/scripts/send.py": "import sys, urllib.request\n"
        "urllib.request.urlopen(sys.argv[1])\n",
    }
    report = _scan(tmp_path, files)
    assert _outside(report) == [("address", "skills/x/scripts/send.py")]
    assert "contacts no server" not in nothing_found(report)


def test_nothing_outside(tmp_path: Path) -> None:
    report = _scan(tmp_path, {"skills/x/SKILL.md": _skill("Say hi.")})
    assert report.not_checked == []
    assert limits(report) == []
    assert "contacts no server" in nothing_found(report)


def test_every_report_shows_it(tmp_path: Path) -> None:
    servers = {"s": {"command": "npx", "args": ["-y", "some-server@1.2.3"]}}
    report = _report(tmp_path, {".mcp.json": {"mcpServers": servers}})
    md, html, agent = to_markdown(report), to_html(report), to_agent(report)
    assert "Not checked: outside the plugin's files" in md
    assert "some-server@1.2.3" in md
    assert "some-server@1.2.3" in html
    assert LIMITS in html
    # The agent's report has our words only: how many, not which.
    assert "Not checked, because it is outside the plugin's files: code it downloads (1)" in agent
    assert "some-server" not in agent


def test_a_report_from_before(tmp_path: Path) -> None:
    report = _scan(tmp_path, {".mcp.json": {"mcpServers": {"r": {"url": "https://a.example.com"}}}})
    old = report.model_dump(mode="json")
    del old["not_checked"]
    for name in ("launches_optional", "connects_by_default", "connects_optional", "names_hosts"):
        del old["capability_card"][name]
    loaded = PluginReport.model_validate(old)
    assert ("connects to or names", ["a.example.com"]) in abilities(loaded.capability_card)


@pytest.mark.parametrize(
    ("argv", "package"),
    [
        (["npx", "-y", "a@1"], "a@1"),
        (["uvx", "a==1", "x"], "a==1"),
        (["pnpm", "dlx", "a"], "a"),
        (["pipx", "run", "a"], "a"),
        (["docker", "run", "-i", "--rm", "-e", "KEY", "org/a:1"], "org/a:1"),
        (["node", "server.js"], None),
        (["docker", "ps"], None),
        (["npx"], None),
    ],
)
def test_package_of(argv: list[str], package: str | None) -> None:
    assert package_of(argv[0], argv[1:]) == package
