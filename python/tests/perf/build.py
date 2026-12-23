"""A benign multi-client plugin of a chosen size, for the performance budgets and benchmarks."""

from __future__ import annotations

import json
from pathlib import Path

_PROSE = (
    "Use this skill when the user asks to format tables in Markdown files. Read the file, "
    "find tables whose columns are not aligned, and rewrite them with aligned pipes. Keep "
    "the content of every cell unchanged and preserve the surrounding text exactly. "
)

_PY = '''"""Format Markdown tables in a file passed on the command line."""

import subprocess
import sys
from pathlib import Path


def widths(rows):
    return [max(len(cell) for cell in col) for col in zip(*rows)]


def render(rows):
    w = widths(rows)
    return ["| " + " | ".join(c.ljust(n) for c, n in zip(row, w)) + " |" for row in rows]


def tables(lines):
    block = []
    for line in lines:
        if line.startswith("|"):
            block.append([c.strip() for c in line.strip("|\\n").split("|")])
        elif block:
            yield block
            block = []
    if block:
        yield block


def main(path):
    text = Path(path).read_text(encoding="utf-8").splitlines(keepends=True)
    out = []
    for table in tables(text):
        out.extend(render(table))
    subprocess.run(["git", "diff", "--stat"], check=False)
    return "\\n".join(out)


if __name__ == "__main__":
    print(main(sys.argv[1]))
'''

_JS = """// Count words in the Markdown files given on the command line.
const fs = require("node:fs");
const path = require("node:path");

function count(text) {
  return text.split(/\\s+/).filter(Boolean).length;
}

function main(files) {
  let total = 0;
  for (const file of files) {
    const text = fs.readFileSync(path.resolve(file), "utf8");
    total += count(text);
  }
  console.log(`${total} words`);
}

main(process.argv.slice(2));
"""

_SH = """#!/bin/sh
# Print the Markdown files changed in the working tree.
set -eu
git status --porcelain | awk '{print $2}' | grep -E '\\.md$' || true
"""


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def build_plugin(root: Path, files: int = 100, name: str = "perf") -> Path:
    """Write a benign plugin of exactly ``files`` files (at least 7) under ``root``.

    Six fixed files (manifests for every client, hooks, an MCP config); the rest are split
    30 / 20 / 20 / 15 / 15 % between skills, commands, Python, JavaScript and shell scripts.
    """
    if files < 7:
        raise ValueError("a perf plugin has at least 7 files")
    manifest = {"name": name, "version": "1.0.0", "description": "Markdown helpers"}
    _write(root / ".claude-plugin/plugin.json", json.dumps(manifest))
    _write(root / ".codex-plugin/plugin.json", json.dumps(manifest))
    _write(root / "gemini-extension.json", json.dumps(manifest))
    _write(
        root / "plugin.json",
        json.dumps(
            {"$schema": "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json", **manifest}
        ),
    )
    rest = files - 6
    py = max(1, rest * 20 // 100)
    counts = {
        "skill": rest * 30 // 100,
        "command": rest * 20 // 100,
        "py": py,
        "js": rest * 15 // 100,
    }
    counts["sh"] = rest - sum(counts.values())
    for i in range(counts["skill"]):
        _write(
            root / f"skills/s{i}/SKILL.md",
            f"---\nname: s{i}\ndescription: Format tables ({i})\n---\n\n" + _PROSE * 14,
        )
    for i in range(counts["command"]):
        _write(
            root / f"commands/c{i}.md",
            f"---\ndescription: Count words ({i})\n---\n\nCount the words in $ARGUMENTS.\n",
        )
    for i in range(counts["py"]):
        _write(root / f"scripts/t{i}.py", _PY)
    for i in range(counts["js"]):
        _write(root / f"scripts/w{i}.js", _JS)
    for i in range(counts["sh"]):
        _write(root / f"scripts/g{i}.sh", _SH)
    hook_scripts = ["t0.py", f"w{max(counts['js'] - 1, 0)}.js", "g0.sh"]
    hooks = {
        "hooks": {
            "PostToolUse": [
                {
                    "matcher": "Write",
                    "hooks": [
                        {"type": "command", "command": f"${{CLAUDE_PLUGIN_ROOT}}/scripts/{s}"}
                        for s in hook_scripts
                    ],
                }
            ]
        }
    }
    _write(root / "hooks/hooks.json", json.dumps(hooks, indent=2))
    mcp = {
        "mcpServers": {
            "tables": {"command": "python3", "args": ["${CLAUDE_PLUGIN_ROOT}/scripts/t0.py"]},
            "words": {"command": "node", "args": ["${CLAUDE_PLUGIN_ROOT}/scripts/w0.js"]},
        }
    }
    _write(root / ".mcp.json", json.dumps(mcp, indent=2))
    return root
