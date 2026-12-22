import json
from pathlib import Path

from pluginspector.ingest.inventory import discover_installed
from pluginspector.models import Platform as P
from pluginspector.reach.profiles import load_profiles

PORTABLE = {"$schema": "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"}


def _write(path: Path, doc: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc))


def make_home(tmp_path: Path) -> tuple[Path, Path]:
    home, project = tmp_path / "home", tmp_path / "proj"
    cache = home / ".claude/plugins/cache/mkt/cb/1.0.0"
    _write(cache / ".claude-plugin/plugin.json", {"name": "cb", "version": "1.0.0"})
    (cache / "skills/a").mkdir(parents=True)
    (cache / "skills/a/SKILL.md").write_text("---\nname: a\ndescription: d\n---\nbody\n")
    _write(
        home / ".claude/plugins/installed_plugins.json",
        {
            "version": 2,
            "plugins": {
                "cb@mkt": [{"installPath": str(cache), "version": "1.0.0", "gitCommitSha": "abc"}]
            },
        },
    )
    _write(home / ".bob/plugins/x/plugin.json", {**PORTABLE, "name": "x", "version": "1"})
    (home / ".bob/plugins/.tmp").mkdir(parents=True)
    _write(home / ".gemini/extensions/y/gemini-extension.json", {"name": "y", "version": "1"})
    _write(home / ".copilot/installed-plugins/m/p/plugin.json", {"name": "p", "version": "1"})
    _write(project / ".bob/plugins/z/plugin.json", {**PORTABLE, "name": "z", "version": "1"})
    return home, project


def test_discover_fake_home(tmp_path: Path) -> None:
    home, project = make_home(tmp_path)
    found = discover_installed(load_profiles(), home, project)
    assert [(i.platform, i.name) for i in found] == [
        (P.BOB, "x"),
        (P.BOB, "z"),
        (P.CLAUDE, "cb"),
        (P.COPILOT, "p"),
        (P.GEMINI, "y"),
    ]
    claude = next(i for i in found if i.platform == P.CLAUDE)
    assert (claude.version, claude.source) == ("1.0.0", "mkt")


def test_discover_without_project_and_client_filter(tmp_path: Path) -> None:
    home, _ = make_home(tmp_path)
    found = discover_installed(load_profiles(), home, None, clients={P.BOB})
    assert [i.name for i in found] == ["x"]


def test_discover_empty_home(tmp_path: Path) -> None:
    assert discover_installed(load_profiles(), tmp_path, None) == []
