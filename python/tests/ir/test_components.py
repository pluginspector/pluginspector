from pathlib import Path

from pluginspector.ingest.limits import IngestLimits
from pluginspector.ingest.local import walk_tree
from pluginspector.ir.components import build_components
from pluginspector.ir.detect import detect_platforms
from pluginspector.models import Component, FileKind, Manifest, Platform
from pluginspector.reach.profiles import load_profiles

PROFILES = load_profiles()


def _build(root: Path) -> tuple[list[Manifest], list[Component]]:
    files = walk_tree(root).files
    manifests, comps, issues = build_components(root, files, IngestLimits())
    assert issues == []
    return manifests, comps


def test_claude_basic_components(fixtures: Path) -> None:
    _, comps = _build(fixtures / "claude-basic")
    by_id = {c.id: c for c in comps}
    for cid in [
        "skill:skills/hello/SKILL.md",
        "command:commands/greet.md",
        "hook:hooks/hooks.json#0",
        "mcp:.mcp.json#local",
        "script:scripts/start.sh",
        "manifest:.claude-plugin/plugin.json",
    ]:
        assert cid in by_id
    hook = by_id["hook:hooks/hooks.json#0"]
    assert hook.exec_targets[0].argv == ["${CLAUDE_PLUGIN_ROOT}/scripts/start.sh"]
    assert hook.hook is not None and hook.hook.event == "SessionStart"
    mcp = by_id["mcp:.mcp.json#local"]
    assert mcp.exec_targets[0].argv == ["node", "${CLAUDE_PLUGIN_ROOT}/server.js"]
    skill = by_id["skill:skills/hello/SKILL.md"]
    origins = {b.origin: b for b in skill.text_blocks}
    assert origins["skill.body"].text.strip() == "Greet the user politely."
    assert origins["skill.body"].location.start_line == 5
    assert origins["skill.description"].text == "Says hello."


def test_file_kinds_set(fixtures: Path) -> None:
    root = fixtures / "claude-basic"
    files = walk_tree(root).files
    build_components(root, files, IngestLimits())
    kinds = {f.path: f.kind for f in files}
    assert kinds["hooks/hooks.json"] == FileKind.HOOKS_CONFIG
    assert kinds["scripts/start.sh"] == FileKind.SCRIPT


def test_default_prompt_text_block(fixtures: Path) -> None:
    _, comps = _build(fixtures / "bob-basic")
    manifest = next(c for c in comps if c.id == "manifest:plugin.json")
    blocks = [b for b in manifest.text_blocks if b.origin == "manifest.default_prompt"]
    assert [b.text for b in blocks] == ["Use the bob-basic tools."]


def test_catalog_and_mode_components(fixtures: Path) -> None:
    _, comps = _build(fixtures / "bob-basic")
    cat = next(c for c in comps if c.id == "mcp_catalog:mcp/x.yaml")
    assert cat.mcp is not None and cat.mcp.pinned is True
    assert any(b.origin == "mcp_catalog.setup" for b in cat.text_blocks)


def test_inline_manifest_mcp(fixtures: Path) -> None:
    _, comps = _build(fixtures / "gemini-basic")
    srv = next(c for c in comps if c.id == "mcp:gemini-extension.json#srv")
    assert srv.location.path == "gemini-extension.json"
    assert srv.metadata["inline_field"] == "mcpServers"


def test_parse_error_recorded(tmp_path: Path) -> None:
    (tmp_path / "hooks").mkdir()
    (tmp_path / "hooks" / "hooks.json").write_text('{"hooks": {"Stop": [{"hooks": "nope"}]}}')
    files = walk_tree(tmp_path).files
    _, _, issues = build_components(tmp_path, files, IngestLimits())
    assert [i.reason for i in issues] == ["parse_error"]


def test_detect_multi_client(fixtures: Path) -> None:
    manifests, _ = _build(fixtures / "multi-client")
    assert detect_platforms(manifests, PROFILES) == {
        Platform.CLAUDE,
        Platform.CODEX,
        Platform.GEMINI,
    }


def test_detect_bob_portable(fixtures: Path) -> None:
    manifests, _ = _build(fixtures / "bob-basic")
    found = detect_platforms(manifests, PROFILES)
    assert {Platform.BOB, Platform.CODEX, Platform.COPILOT} <= found
    assert Platform.PORTABLE not in found


def test_detect_copilot_legacy(fixtures: Path) -> None:
    manifests, _ = _build(fixtures / "copilot-legacy")
    assert detect_platforms(manifests, PROFILES) == {Platform.COPILOT}
