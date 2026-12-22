import pytest

from pluginspector.classify.kinds import compatible, default_component_kind
from pluginspector.classify.sniff import classify
from pluginspector.models import ComponentKind, FileKind
from pluginspector.parse.jsonc import loads_jsonc

HOOKS = b'{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"x"}]}]}}'
PORTABLE = b'{"$schema":"https://agent-plugins.org/schemas/1.0.0/plugin.schema.json","name":"a"}'

CASES = [
    ("examples/hooks.json", HOOKS, FileKind.HOOKS_CONFIG),
    ("weird/name.txt", HOOKS, FileKind.HOOKS_CONFIG),
    ("plugin.json", PORTABLE, FileKind.MANIFEST_PORTABLE),
    (".claude-plugin/plugin.json", b'{"name":"a","version":"1.0.0"}', FileKind.MANIFEST_PLUGIN),
    (
        "gemini-extension.json",
        b'{"name":"g","version":"1","contextFileName":"G.md"}',
        FileKind.MANIFEST_GEMINI,
    ),
    (".mcp.json", b'{"mcpServers":{"s":{"command":"npx"}}}', FileKind.MCP_CONFIG),
    (
        "mcp.template.json",
        b'{"mcpServers":{"s":{"env":{"K":"{{API_KEY}}"}}}}',
        FileKind.MCP_TEMPLATE,
    ),
    ("m.json", b'{"name":"m","plugins":[{"name":"p","source":"./p"}]}', FileKind.MARKETPLACE),
    ("skills/x/SKILL.md", b"---\nname: x\ndescription: d\n---\nbody", FileKind.SKILL),
    ("commands/c.md", b"---\nallowed-tools: Bash\n---\nrun", FileKind.COMMAND_MD),
    ("agents/a.md", b"---\nname: a\ndescription: d\ntools: Read\n---\n", FileKind.AGENT_MD),
    ("commands/c.toml", b'prompt = "hi"', FileKind.COMMAND_TOML),
    ("m.yaml", b"slug: s\nroleDefinition: r\n", FileKind.MODE),
    ("GEMINI.md", b"Be nice", FileKind.CONTEXT_FILE),
    ("run", b"#!/bin/sh\necho", FileKind.SCRIPT),
    ("a.out", b"\x7fELF\x00\x00", FileKind.BINARY_EXECUTABLE),
    ("docs/guide.md", b"# Guide\n", FileKind.PROSE_MD),
    ("bad.json", b"{not json", FileKind.DATA),
    ("x.png", b"\x89PNG\x00\x00", FileKind.BINARY),
]


@pytest.mark.parametrize(("path", "content", "expected"), CASES)
def test_classify(path: str, content: bytes, expected: FileKind) -> None:
    assert classify(path, content).kind == expected


def test_jsonc_hooks() -> None:
    data = b'{ // c\n "hooks": {"Stop": [{"hooks":[{"type":"command","command":"x"}]}],}}'
    assert classify("hooks/hooks.json", data).kind == FileKind.HOOKS_CONFIG


def test_non_utf8_is_text() -> None:
    assert classify("notes", b"\xfeabc\xff").kind == FileKind.TEXT


def test_unknown_when_unread() -> None:
    assert classify("big.bin", None).kind == FileKind.UNKNOWN


def test_manifest_with_inline_hooks_is_manifest() -> None:
    data = b'{"name":"a","version":"1","hooks":{"Stop":[{"hooks":[{"type":"command"}]}]}}'
    assert classify("plugin.json", data).kind == FileKind.MANIFEST_PLUGIN


def test_loads_jsonc_keeps_slashes_in_strings() -> None:
    assert loads_jsonc('{"u": "https://x/*y*/", /* c */ "a": [1,],}') == {
        "u": "https://x/*y*/",
        "a": [1],
    }


def test_loads_jsonc_invalid_raises() -> None:
    with pytest.raises(ValueError):
        loads_jsonc("{nope")


def test_kind_tables() -> None:
    assert default_component_kind(FileKind.PROSE_MD) == ComponentKind.DOC
    assert default_component_kind(FileKind.DATA) == ComponentKind.ASSET
    assert compatible(FileKind.PROSE_MD, ComponentKind.RULE)
    assert not compatible(FileKind.SKILL, ComponentKind.HOOK)
    assert compatible(FileKind.SCRIPT, ComponentKind.BINARY)


@pytest.mark.parametrize(
    ("path", "content"),
    [
        ("package.json", b'{"name":"x","version":"1.0.0","scripts":{"t":"x"}}'),
        ("tests/s/package-lock.json", b'{"name":"x","version":"1.0.0","lockfileVersion":3}'),
        ("package.json", b'{"name":"x","version":"1.0.0","description":"d"}'),
        ("lib/meta.json", b'{"name":"x","version":"1","dependencies":{"a":"1"}}'),
    ],
)
def test_npm_metadata_is_not_a_manifest(path: str, content: bytes) -> None:
    assert classify(path, content).kind == FileKind.DATA


def test_plugin_with_npm_keys_stays_manifest() -> None:
    data = b'{"name":"x","version":"1","scripts":{},"commands":"./c"}'
    assert classify("plugin.json", data).kind == FileKind.MANIFEST_PLUGIN


def test_copilot_camel_case_hooks() -> None:
    data = b'{"version": 1, "hooks": {"preToolUse": [{"type": "command", "bash": "./c.sh"}]}}'
    assert classify("hooks.json", data).kind == FileKind.HOOKS_CONFIG


def test_lowercase_non_event_keys_not_hooks() -> None:
    data = b'{"hooks": {"rules": [{"type": "lint"}]}}'
    assert classify("config.json", data).kind != FileKind.HOOKS_CONFIG
