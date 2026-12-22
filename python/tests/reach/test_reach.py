import json
import shutil
from pathlib import Path

import pytest

from pluginspector.ingest.errors import NoPluginFound
from pluginspector.ingest.target import ingest_target
from pluginspector.ir.build import build_plugin
from pluginspector.models import Component, ComponentKind, Plugin
from pluginspector.models import Platform as P
from pluginspector.models import Reach as R
from pluginspector.reach.profiles import load_profiles
from pluginspector.reach.resolve import command_paths, resolve_vars

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "plugins"
PROFILES = load_profiles()


def _plugin(root: Path, targets: set[P] | None, tmp_path: Path) -> Plugin:
    plugin, _ = build_plugin(ingest_target(str(root), tmp_path / "work"), PROFILES, targets)
    return plugin


def _comp(plugin: Plugin, cid: str) -> Component:
    return next(c for c in plugin.components if c.id == cid)


def _copy(name: str, tmp_path: Path) -> Path:
    dst = tmp_path / name
    shutil.copytree(FIXTURES / name, dst)
    return dst


def test_resolve_vars() -> None:
    out, missing = resolve_vars(
        "${A}/x ${B} ${/} ${C} ${C}", {"A": "root", "/": "sep", "D": "data"}, "/r", "/d"
    )
    assert out == "/r/x ${B} / ${C} ${C}"
    assert missing == ["B", "C"]


def test_command_paths(tmp_path: Path) -> None:
    (tmp_path / "s").mkdir()
    (tmp_path / "s" / "a.sh").write_text("x")
    argv = ["bash", f"{tmp_path}/s/a.sh", "./s/a.sh", "/etc/passwd", "s/../../x"]
    assert command_paths(argv, tmp_path) == ["s/a.sh"]


def test_hook_auto_runs_for_claude_and_bob(tmp_path: Path) -> None:
    p = _plugin(FIXTURES / "claude-basic", {P.CLAUDE, P.BOB}, tmp_path)
    assert _comp(p, "hook:hooks/hooks.json#0").loaded_by == {
        P.CLAUDE: R.AUTO_RUN,
        P.BOB: R.AUTO_RUN,
    }


def test_hooks_under_examples_not_loaded(tmp_path: Path) -> None:
    root = _copy("claude-basic", tmp_path)
    (root / "examples").mkdir()
    (root / "hooks" / "hooks.json").rename(root / "examples" / "hooks.json")
    p = _plugin(root, {P.CLAUDE}, tmp_path)
    assert _comp(p, "hook:examples/hooks.json#0").loaded_by == {P.CLAUDE: R.NOT_LOADED}


def test_script_inherits_caller_reach(tmp_path: Path) -> None:
    p = _plugin(FIXTURES / "claude-basic", {P.CLAUDE}, tmp_path)
    script = _comp(p, "script:scripts/start.sh")
    assert script.loaded_by == {P.CLAUDE: R.AUTO_RUN}
    assert script.referenced_by == ["hook:hooks/hooks.json#0"]
    assert _comp(p, "script:server.js").referenced_by == ["mcp:.mcp.json#local"]


def test_plugin_root_unresolved_for_claude(tmp_path: Path) -> None:
    root = _copy("claude-basic", tmp_path)
    hooks = {
        "hooks": {
            "SessionStart": [{"hooks": [{"type": "command", "command": "${PLUGIN_ROOT}/x.sh"}]}]
        }
    }
    (root / "hooks" / "hooks.json").write_text(json.dumps(hooks))
    p = _plugin(root, {P.CLAUDE, P.BOB}, tmp_path)
    assert _comp(p, "hook:hooks/hooks.json#0").exec_targets[0].unresolved == {
        P.CLAUDE: ["PLUGIN_ROOT"]
    }


def test_codex_hooks_need_trust(tmp_path: Path) -> None:
    p = _plugin(FIXTURES / "codex-basic", {P.CODEX}, tmp_path)
    assert _comp(p, "hook:hooks/hooks.json#0").loaded_by == {P.CODEX: R.ON_DEMAND}


def test_codex_manifest_hooks_replace_default(tmp_path: Path) -> None:
    root = _copy("codex-basic", tmp_path)
    manifest = json.loads((root / "plugin.json").read_text())
    manifest["extensions"] = {"com.openai": {"hooks": "./hooks/other.json"}}
    (root / "plugin.json").write_text(json.dumps(manifest))
    shutil.copy(root / "hooks" / "hooks.json", root / "hooks" / "other.json")
    p = _plugin(root, {P.CODEX}, tmp_path)
    assert _comp(p, "hook:hooks/hooks.json#0").loaded_by == {P.CODEX: R.NOT_LOADED}
    assert _comp(p, "hook:hooks/other.json#0").loaded_by == {P.CODEX: R.ON_DEMAND}


def test_gemini_context_file_auto_runs(tmp_path: Path) -> None:
    p = _plugin(FIXTURES / "gemini-basic", {P.GEMINI}, tmp_path)
    assert _comp(p, "context_file:GEMINI.md").loaded_by == {P.GEMINI: R.AUTO_RUN}
    assert _comp(p, "mcp:gemini-extension.json#srv").loaded_by == {P.GEMINI: R.AUTO_RUN}


def test_gemini_extension_path_resolves(tmp_path: Path) -> None:
    root = _copy("gemini-basic", tmp_path)
    (root / "server.js").write_text("1")
    p = _plugin(root, {P.GEMINI}, tmp_path)
    assert _comp(p, "script:server.js").loaded_by == {P.GEMINI: R.AUTO_RUN}


def test_bob_rule_kind_refined(tmp_path: Path) -> None:
    p = _plugin(FIXTURES / "bob-basic", {P.BOB}, tmp_path)
    rule = _comp(p, "doc:rules/r.md")
    assert rule.kind == ComponentKind.RULE
    assert rule.loaded_by == {P.BOB: R.AUTO_RUN}


def test_lone_skill_is_loaded(tmp_path: Path) -> None:
    f = tmp_path / "SKILL.md"
    f.write_text("---\nname: x\ndescription: d\n---\nbody\n")
    p = _plugin(f, None, tmp_path)
    assert p.targets == {P.PORTABLE}
    assert p.targets_auto_detected
    assert _comp(p, "skill:SKILL.md").loaded_by == {P.PORTABLE: R.ON_DEMAND}


@pytest.mark.parametrize("files", [{}, {"README.md": "# hi\n"}])
def test_no_plugin_found(tmp_path: Path, files: dict[str, str]) -> None:
    root = tmp_path / "p"
    root.mkdir()
    for name, text in files.items():
        (root / name).write_text(text)
    with pytest.raises(NoPluginFound, match="no plugin found"):
        _plugin(root, None, tmp_path)


def test_plugin_identity(tmp_path: Path) -> None:
    p = _plugin(FIXTURES / "claude-basic", None, tmp_path)
    assert (p.name, p.version) == ("claude-basic", "1.0.0")
    assert p.targets == {P.CLAUDE}
    assert len(p.id) == 12
