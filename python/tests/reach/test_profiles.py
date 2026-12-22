from pathlib import Path

import pytest
from pydantic import ValidationError

from pluginspector.models import ComponentKind, FileKind, Manifest, Platform
from pluginspector.reach.globmatch import glob_match
from pluginspector.reach.profiles import load_profiles, select_profile

BASE = """
manifests: [{glob: "plugin.json", kind: manifest_plugin}]
auto_run_kinds: [hook]
variables: {}
"""


def _write(d: Path, name: str, body: str) -> None:
    (d / f"{name}.yaml").write_text(body)


def test_glob_doublestar() -> None:
    assert glob_match("commands/**/*.toml", "commands/gcs/sync.toml")
    assert glob_match("commands/**/*.toml", "commands/deploy.toml")
    assert not glob_match("commands/**/*.toml", "x/commands/a.toml")
    assert not glob_match("skills/*/SKILL.md", "skills/a/b/SKILL.md")


def test_unknown_key_rejected(tmp_path: Path) -> None:
    _write(tmp_path, "claude", "platform: claude\ncomponents: {}\nfoo: 1\n" + BASE)
    with pytest.raises(ValidationError):
        load_profiles(tmp_path)


def test_extends_cycle_rejected(tmp_path: Path) -> None:
    _write(tmp_path, "claude", "platform: claude\nextends: bob\ncomponents: {}\n" + BASE)
    _write(tmp_path, "bob", "platform: bob\nextends: claude\ncomponents: {}\n" + BASE)
    with pytest.raises(ValueError, match="profile extends cycle"):
        load_profiles(tmp_path)


def test_extends_merges(tmp_path: Path) -> None:
    _write(tmp_path, "claude", "platform: claude\ncomponents: {skill: [a]}\n" + BASE)
    _write(tmp_path, "bob", "platform: bob\nextends: claude\ncomponents: {skill: [b, a]}\n")
    bob = load_profiles(tmp_path)[Platform.BOB][0]
    assert bob.components[ComponentKind.SKILL] == ["a", "b"]
    assert bob.auto_run_kinds == {ComponentKind.HOOK}


def test_loads_strips_hoist_dir_and_checks_kind(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "bob",
        "platform: bob\nhoist_dirs: [com.ibm.bob]\ncomponents: {skill: ['skills/*/SKILL.md']}\n"
        + BASE,
    )
    bob = load_profiles(tmp_path)[Platform.BOB][0]
    assert bob.loads("com.ibm.bob/skills/a/SKILL.md", FileKind.SKILL) == ComponentKind.SKILL
    assert bob.loads("skills/a/SKILL.md", FileKind.HOOKS_CONFIG) is None
    assert bob.loads("plugin.json", FileKind.MANIFEST_PLUGIN) == ComponentKind.MANIFEST


def test_select_profile_honors_schema(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "copilot",
        "platform: copilot\ncomponents: {}\nauto_run_kinds: []\nvariables: {}\n"
        "manifests: [{glob: plugin.json, kind: manifest_portable, schema: required}]\n",
    )
    _write(
        tmp_path,
        "copilot-legacy",
        "platform: copilot\nvariant: legacy\ncomponents: {}\nauto_run_kinds: []\nvariables: {}\n"
        "manifests: [{glob: plugin.json, kind: manifest_plugin, schema: forbidden}]\n",
    )
    cands = load_profiles(tmp_path)[Platform.COPILOT]
    legacy = Manifest(
        platform_hint=FileKind.MANIFEST_PLUGIN,
        path="plugin.json",
        raw={"name": "x"},
        name="x",
        version=None,
    )
    assert select_profile(cands, [legacy]).variant == "legacy"
    assert select_profile(cands, []).variant == "default"
