"""plugin/: PluginSpector packaged as a plugin is SAFE and fully loaded by every client."""

import json
from pathlib import Path

from pluginspector import __version__, scan
from pluginspector.models import ComponentKind, Platform, Reach, Verdict

PLUGIN = Path(__file__).resolve().parents[2] / "plugin"
ALL = [p.value for p in Platform if p != Platform.PORTABLE]


def test_self_plugin_safe_everywhere() -> None:
    report = scan(str(PLUGIN), platforms=ALL)
    assert report.errors == []
    [pr] = report.plugins
    assert pr.risk_assessment.verdict == Verdict.SAFE
    assert pr.risk_assessment.score <= 10
    assert [f.rule_id for f in pr.findings if not f.inert] == []
    for client in ALL:
        loaded = {
            c.kind
            for c in pr.plugin.components
            if c.loaded_by.get(Platform(client), Reach.NOT_LOADED) != Reach.NOT_LOADED
        }
        need = {ComponentKind.SKILL, ComponentKind.COMMAND, ComponentKind.MCP_SERVER}
        assert need <= loaded, (client, need - loaded)


def test_self_plugin_version_matches() -> None:
    for rel in (".mcp.json", "mcp.json", "gemini-extension.json"):
        servers = json.loads((PLUGIN / rel).read_text())["mcpServers"]
        assert servers["pluginspector"]["args"] == ["-y", f"pluginspector@{__version__}", "mcp"]
    for rel in (".claude-plugin/plugin.json", "plugin.json", "gemini-extension.json"):
        assert json.loads((PLUGIN / rel).read_text())["version"] == __version__
