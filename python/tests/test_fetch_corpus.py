"""The corpus holds github/awesome-copilot's plugins as they are served."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

from fetch_corpus import assemble  # noqa: E402

CATALOG = {
    "agents": ["./agents/helper.md"],
    "skills": ["./skills/x/"],
    "extensions": ["./extensions/board"],
}


def _repo(root: Path) -> Path:
    files = {
        "plugins/a/plugin.json": json.dumps(
            {
                "name": "a",
                "version": "1.0.0",
                "private": True,
                "extensions": {"com.github.awesome-copilot": CATALOG},
            }
        ),
        "agents/helper.agent.md": "help",
        "skills/x/SKILL.md": "skill",
        "extensions/board/extension.mjs": "export {};",
    }
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return root


def test_assemble(tmp_path: Path) -> None:
    assert assemble(_repo(tmp_path)) == 1
    plugin = tmp_path / "plugins" / "a"
    assert (plugin / "com.github.copilot/agents/helper.md").read_text() == "help"
    assert (plugin / "com.github.copilot/extensions/board/extension.mjs").is_file()
    assert (plugin / "skills/x/SKILL.md").is_file()
    assert set(json.loads((plugin / "plugin.json").read_text())) == {"$schema", "name", "version"}


def test_assemble_fails_on_a_missing_part(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "agents/helper.agent.md").unlink()
    with pytest.raises(FileNotFoundError):
        assemble(repo)
