"""The MCP server: scan_plugin, inventory, explain_rule."""

import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import anyio
from click.testing import CliRunner
from mcp import Client, StdioServerParameters

from pluginspector.cli import main
from pluginspector.mcp_server import build_server

TESTS = Path(__file__).resolve().parent
BAD = TESTS / "corpus" / "synthetic" / "reverse-shell-script"
CLEAN = TESTS / "fixtures" / "plugins" / "claude-basic"


def run(fn: Callable[[Client], Awaitable[Any]], server: Any = None) -> Any:
    async def go() -> Any:
        async with Client(server if server is not None else build_server()) as client:
            return await fn(client)

    return anyio.run(go)


def call(name: str, args: dict[str, Any]) -> Any:
    async def fn(client: Client) -> Any:
        result = await client.call_tool(name, args)
        assert not result.is_error, result
        return result.structured_content

    return run(fn)


def test_tools_listed() -> None:
    async def fn(client: Client) -> list[str]:
        return sorted(t.name for t in (await client.list_tools()).tools)

    assert run(fn) == ["explain_rule", "inventory", "scan_plugin"]


def test_scan_plugin_tool() -> None:
    out = call("scan_plugin", {"target": str(BAD)})
    assert out["safe_to_install"] is False
    [p] = out["plugins"]
    assert p["verdict"] == "DO NOT INSTALL"
    assert p["problems"] and {"rule_id", "severity", "title", "places", "why", "fix"} <= set(
        p["problems"][0]
    )
    assert "scripts/check.sh:3" in p["problems"][0]["places"]
    assert p["can_do"]["runs by itself"] == 1

    clean = call("scan_plugin", {"target": str(CLEAN), "platforms": ["claude"]})
    assert clean["safe_to_install"] is True


def test_scan_plugin_bad_target() -> None:
    out = call("scan_plugin", {"target": str(TESTS / "does-not-exist")})
    assert out["safe_to_install"] is False
    assert out["errors"]


def test_explain_rule_tool() -> None:
    out = call("explain_rule", {"rule_id": "hk4"})
    assert out["id"] == "HK4" and out["severity"] == "high"
    assert "error" in call("explain_rule", {"rule_id": "ZZ9"})


def test_inventory_tool(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    out = call("inventory", {"clients": ["claude"]})
    assert out["plugins"] == [] and out["safe_to_install"] is True


def test_http_must_be_loopback() -> None:
    r = CliRunner().invoke(main, ["mcp", "--http", "0.0.0.0:8000"])
    assert r.exit_code == 2
    assert "loopback" in r.output
    r = CliRunner().invoke(main, ["mcp", "--http", "nonsense"])
    assert r.exit_code == 2


def test_stdio_round_trip() -> None:
    params = StdioServerParameters(command=sys.executable, args=["-m", "pluginspector", "mcp"])

    async def fn(client: Client) -> Any:
        result = await client.call_tool("explain_rule", {"rule_id": "HK4"})
        return result.structured_content

    assert run(fn, params)["id"] == "HK4"
