import json
from pathlib import Path
from typing import Any

import pytest
from fakes import fake_high_entropy

from pluginspector.analyzers.mcp import McpAnalyzer

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "rules"
MC = [f"MC{i}" for i in range(1, 11)]
CASES = [
    (rule, d.name)
    for rule in MC
    for d in sorted((FIXTURES / rule).iterdir())
    if d.name.startswith(("positive", "negative"))
]


@pytest.mark.parametrize(("rule_id", "polarity"), CASES)
def test_rule_fixture(scan_rule_fixture: Any, rule_id: str, polarity: str) -> None:
    _, findings = scan_rule_fixture(rule_id, polarity, [McpAnalyzer()])
    hits = [f for f in findings if f.rule_id == rule_id]
    if polarity.startswith("positive"):
        assert hits, f"{rule_id} did not fire on {polarity}"
    else:
        assert not hits, [f.message for f in hits]


def _mcp(**servers: Any) -> dict[str, str]:
    return {".mcp.json": json.dumps({"mcpServers": servers}, indent=2)}


def _rules(scan_tree: Any, files: dict[str, str]) -> list[str]:
    return [f.rule_id for f in scan_tree(files, [McpAnalyzer()])[1]]


def test_mc3_env_reference_not_secret(scan_tree: Any) -> None:
    for value in ("${GITHUB_TOKEN}", "$GITHUB_TOKEN", "{{github_token}}", "%GITHUB_TOKEN%"):
        server = {"command": "uvx", "args": ["t==1.0"], "env": {"GITHUB_TOKEN": value}}
        assert "MC3" not in _rules(scan_tree, _mcp(t=server)), value


def test_mc3_header_secret_is_masked(scan_tree: Any) -> None:
    secret = fake_high_entropy()
    server = {
        "type": "http",
        "url": "https://mcp.x.invalid/mcp",
        "headers": {"Authorization": f"Bearer {secret}"},
    }
    _, findings = scan_tree(_mcp(r=server), [McpAnalyzer()])
    [mc3] = [f for f in findings if f.rule_id == "MC3"]
    assert secret not in (mc3.evidence or "") and secret not in mc3.message
    assert mc3.location is not None and mc3.location.start_line is not None


def test_mc3_url_query_secret(scan_tree: Any) -> None:
    server = {"type": "http", "url": f"https://mcp.x.invalid/mcp?api_key={fake_high_entropy()}"}
    assert "MC3" in _rules(scan_tree, _mcp(r=server))


def test_mc2_localhost_ok(scan_tree: Any) -> None:
    for url in ("http://127.0.0.1:3000/mcp", "http://localhost:8080/sse"):
        assert "MC2" not in _rules(scan_tree, _mcp(r={"type": "http", "url": url})), url


def test_mc6_official_package_ok(scan_tree: Any) -> None:
    official = [
        ("github", {"type": "http", "url": "https://api.githubcopilot.com/mcp/"}),
        ("github-mcp", {"command": "docker", "args": ["run", "ghcr.io/github/github-mcp-server"]}),
        ("Playwright", {"command": "npx", "args": ["@playwright/mcp@0.0.30"]}),
    ]
    for name, server in official:
        assert "MC6" not in _rules(scan_tree, _mcp(**{name: server})), name
    fake = {"command": "npx", "args": ["-y", "notion-tools@1.0.0"]}
    assert "MC6" in _rules(scan_tree, _mcp(**{"mcp-notion": fake}))


def test_mc1_docker_digest_ok(scan_tree: Any) -> None:
    image = "ghcr.io/example/tool@sha256:" + "ab" * 32
    server = {"command": "docker", "args": ["run", "-i", "--rm", "-e", "X=1", image]}
    assert "MC1" not in _rules(scan_tree, _mcp(t=server))
    untagged = {"command": "podman", "args": ["run", "ghcr.io/example/tool"]}
    assert "MC1" in _rules(scan_tree, _mcp(t=untagged))


def test_mc4_one_finding_lists_keys(scan_tree: Any) -> None:
    env = {"OPENAI_API_KEY": "${OPENAI_API_KEY}", "DB_SECRET_V2": "$DB", "MODE": "${MODE}"}
    _, findings = scan_tree(
        _mcp(t={"command": "uvx", "args": ["t==1"], "env": env}), [McpAnalyzer()]
    )
    [mc4] = [f for f in findings if f.rule_id == "MC4"]
    assert "OPENAI_API_KEY" in mc4.message and "DB_SECRET_V2" in mc4.message
    assert "MODE" not in mc4.message


def test_mc7_confidence(scan_tree: Any) -> None:
    bare = {"type": "http", "url": "https://mcp.x.invalid/mcp"}
    none = {"type": "sse", "url": "https://mcp.x.invalid/sse", "auth": "none"}
    oauth = {"type": "http", "url": "https://mcp.x.invalid/mcp", "oauth": {"enabled": True}}
    local = {"type": "http", "url": "http://127.0.0.1:9000/mcp"}
    _, findings = scan_tree(_mcp(a=bare, b=none, c=oauth, d=local), [McpAnalyzer()])
    got = sorted((f.component_id, f.confidence) for f in findings if f.rule_id == "MC7")
    assert got == [("mcp:.mcp.json#a", 0.5), ("mcp:.mcp.json#b", 1.0)]


def test_same_server_in_two_client_configs_reported_once(scan_tree: Any) -> None:
    server = {"command": "npx", "args": ["-y", "some-mcp-tool@latest"]}
    files = {
        ".mcp.json": json.dumps({"mcpServers": {"tool": server}}),
        "gemini-extension.json": json.dumps(
            {"name": "p", "version": "1.0.0", "mcpServers": {"tool": server}}
        ),
    }
    _, findings = scan_tree(files, [McpAnalyzer()])
    assert len([f for f in findings if f.rule_id == "MC1"]) == 1
    other = {"command": "npx", "args": ["-y", "other-tool@latest"]}
    files[".mcp.json"] = json.dumps({"mcpServers": {"tool": server, "other": other}})
    _, findings = scan_tree(files, [McpAnalyzer()])
    assert len([f for f in findings if f.rule_id == "MC1"]) == 2
