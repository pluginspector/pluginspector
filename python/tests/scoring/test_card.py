import json
import shutil
from pathlib import Path

from pluginspector.ingest.target import ingest_target
from pluginspector.ir.build import build_plugin
from pluginspector.models import MarketplaceEntry, Platform, Plugin
from pluginspector.reach.profiles import load_profiles
from pluginspector.scoring.card import build_card

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "plugins"
PROFILES = load_profiles()


def _plugin(root: Path, tmp_path: Path, targets: set[Platform] | None = None) -> Plugin:
    plugin, _ = build_plugin(ingest_target(str(root), tmp_path / "work"), PROFILES, targets)
    return plugin


def _with_mcp(tmp_path: Path, servers: dict[str, object]) -> Plugin:
    root = tmp_path / "p"
    shutil.copytree(FIXTURES / "claude-basic", root)
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": servers}))
    return _plugin(root, tmp_path, {Platform.CLAUDE})


def test_claude_basic_card(tmp_path: Path) -> None:
    card = build_card(_plugin(FIXTURES / "claude-basic", tmp_path, {Platform.CLAUDE}))
    assert card.runs_automatically == [
        "SessionStart hook: ${CLAUDE_PLUGIN_ROOT}/scripts/start.sh",
        "MCP server local at startup",
    ]
    assert card.launches_processes == [
        "${CLAUDE_PLUGIN_ROOT}/scripts/start.sh",
        "node ${CLAUDE_PLUGIN_ROOT}/server.js",
    ]
    assert card.network == []
    assert card.reads_credentials == []
    assert card.writes_outside_project == []
    assert card.model_visible_prose == {"skill": 1, "command": 1}
    assert card.unpinned_sources == []


def test_unpinned_npx_listed(tmp_path: Path) -> None:
    card = build_card(_with_mcp(tmp_path, {"s": {"command": "npx", "args": ["-y", "pkg"]}}))
    assert card.unpinned_sources == ["s: npx -y pkg"]


def test_credentials_env_names(tmp_path: Path) -> None:
    servers = {
        "r": {
            "url": "https://api.example.com:8443/mcp?x=1",
            "headers": {"Authorization": "Bearer ${T}", "Accept": "json"},
        },
        "s": {"command": "x", "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}", "MODE": "1"}},
    }
    card = build_card(_with_mcp(tmp_path, servers))
    assert card.reads_credentials == ["r: Authorization", "s: GITHUB_TOKEN"]
    assert card.network == ["api.example.com"]  # plan 2 Task 8: one host list


def test_unpinned_marketplace_git_source(tmp_path: Path) -> None:
    plugin = _plugin(FIXTURES / "claude-basic", tmp_path, {Platform.CLAUDE})
    plugin.marketplace_entry = MarketplaceEntry(
        marketplace="m", name="claude-basic", source_kind="github", location="o/r", ref="main"
    )
    assert build_card(plugin).unpinned_sources == ["marketplace m: o/r (main, no sha)"]


def test_not_loaded_components_ignored(tmp_path: Path) -> None:
    card = build_card(_plugin(FIXTURES / "gemini-basic", tmp_path, {Platform.CLAUDE}))
    assert card.runs_automatically == []
    assert card.model_visible_prose == {}
