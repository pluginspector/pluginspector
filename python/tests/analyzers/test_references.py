import json
from typing import Any

from pluginspector.models import Platform, Reach
from pluginspector.reach.references import mentions

MANIFEST = {".claude-plugin/plugin.json": '{"name": "p", "version": "1.0.0"}'}


def _reach(scan_tree: Any, files: dict[str, str]) -> dict[str, Reach]:
    plugin, _ = scan_tree({**MANIFEST, **files}, [])
    return {c.location.path: c.loaded_by[Platform.CLAUDE] for c in plugin.components}


def test_skill_leads_to_script_leads_to_import(scan_tree: Any) -> None:
    reach = _reach(
        scan_tree,
        {
            "skills/a/SKILL.md": "Run `python3 scripts/go.py`.\n",
            "skills/a/scripts/go.py": "from helper import x\n",
            "skills/a/scripts/helper.py": "x = 1\n",
            "skills/a/scripts/unused.py": "y = 1\n",
        },
    )
    assert reach["skills/a/scripts/go.py"] is Reach.ON_DEMAND
    assert reach["skills/a/scripts/helper.py"] is Reach.ON_DEMAND
    assert reach["skills/a/scripts/unused.py"] is Reach.NOT_LOADED


def test_what_a_hook_imports_runs_automatically(scan_tree: Any) -> None:
    command = "node ${CLAUDE_PLUGIN_ROOT}/h/a.js"
    hooks = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": command}]}]}}
    reach = _reach(
        scan_tree,
        {
            "hooks/hooks.json": json.dumps(hooks),
            "h/a.js": "const b = require('./b');\n",
            "h/b.js": "module.exports = 1;\n",
        },
    )
    assert reach["h/b.js"] is Reach.AUTO_RUN


def test_a_folder_named_in_a_skill_covers_its_scripts(scan_tree: Any) -> None:
    files = {"skills/a/SKILL.md": "Run the scripts in `tools/`.\n", "skills/a/tools/x.sh": "ls\n"}
    assert _reach(scan_tree, files)["skills/a/tools/x.sh"] is Reach.ON_DEMAND


def test_reference_cycle_ends(scan_tree: Any) -> None:
    files = {
        "skills/a/SKILL.md": "See `one.md`.\n",
        "skills/a/one.md": "See `two.md`.\n",
        "skills/a/two.md": "See `one.md`.\n",
    }
    assert _reach(scan_tree, files)["skills/a/two.md"] is Reach.ON_DEMAND


def test_markdown_is_what_its_folder_says(scan_tree: Any) -> None:
    front = "---\nname: x\ndescription: y\n---\nBody\n"
    files = {
        "agents/a.md": front,
        "commands/c.md": front,
        "output-styles/o.md": front,
        "skills/s/SKILL.md": "No frontmatter at all.\n",
    }
    plugin, _ = scan_tree({**MANIFEST, **files}, [])
    kinds = {c.location.path: c.kind.value for c in plugin.components}
    assert kinds["agents/a.md"] == "agent"
    assert kinds["commands/c.md"] == "command"
    assert kinds["output-styles/o.md"] == "output_style"
    assert kinds["skills/s/SKILL.md"] == "skill"


def test_paths_leaving_the_plugin_are_not_followed() -> None:
    assert "../../etc/passwd" in set(mentions("cat ../../etc/passwd"))  # named, never resolved
