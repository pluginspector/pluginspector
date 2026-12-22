import pytest

from pluginspector.parse.mcp import is_pinned, parse_mcp


@pytest.mark.parametrize(
    ("command", "args", "expected"),
    [
        ("npx", ["-y", "pkg"], False),
        ("npx", ["-y", "pkg@1.2.3"], True),
        ("npx", ["pkg@latest"], False),
        ("npx", ["-y", "@scope/pkg@2.0.0"], True),
        ("npx", ["@scope/pkg"], False),
        ("uvx", ["pkg==1.0"], True),
        ("uvx", ["pkg"], False),
        ("docker", ["run", "-i", "img@sha256:" + "ab" * 32], True),
        ("docker", ["run", "img:latest"], False),
        ("docker", ["run", "--rm", "img:1.4"], True),
        ("node", ["server.js"], None),
        ("pnpm", ["dlx", "pkg@1.0.0"], True),
        ("pipx", ["run", "pkg"], False),
    ],
)
def test_is_pinned(command: str, args: list[str], expected: bool | None) -> None:
    assert is_pinned(command, args) == expected


def test_stdio_server() -> None:
    [s], issues = parse_mcp({"mcpServers": {"a": {"command": "npx", "args": ["-y", "pkg"]}}})
    assert (s.name, s.transport, s.command, s.args, s.pinned) == (
        "a",
        "stdio",
        "npx",
        ["-y", "pkg"],
        False,
    )
    assert issues == []


def test_url_transport() -> None:
    [s], _ = parse_mcp({"mcpServers": {"r": {"url": "https://x"}}})
    assert (s.transport, s.url, s.pinned) == ("http", "https://x", None)


def test_explicit_type_and_servers_key() -> None:
    [s], _ = parse_mcp(
        {"servers": {"r": {"type": "sse", "url": "https://x", "headers": {"A": "b"}}}}
    )
    assert (s.transport, s.headers) == ("sse", {"A": "b"})


def test_openai_auth() -> None:
    doc = {
        "mcpServers": {
            "r": {"url": "https://x", "extensions": {"com.openai": {"auth": {"type": "oauth"}}}}
        }
    }
    [s], _ = parse_mcp(doc)
    assert s.auth == "oauth"


def test_bob_catalog_content() -> None:
    doc = {"id": "x", "type": "mcp", "content": '{"command": "uvx", "args": ["x-server==1.0"]}'}
    [s], issues = parse_mcp(doc)
    assert (s.name, s.command, s.pinned) == ("x", "uvx", True)
    assert issues == []


def test_template_flag() -> None:
    [s], _ = parse_mcp({"mcpServers": {"t": {"command": "x", "env": {"K": "{{API_KEY}}"}}}})
    assert s.template is True


def test_bad_server_is_issue() -> None:
    servers, issues = parse_mcp({"mcpServers": {"bad": "nope"}})
    assert servers == []
    assert [i.reason for i in issues] == ["mcp_shape"]
