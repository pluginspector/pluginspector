"""Split Markdown into YAML frontmatter and body."""

from __future__ import annotations

from typing import Any

import yaml

from pluginspector.parse.depth import TooDeep
from pluginspector.parse.safe_yaml import load_yaml

MAX_FRONTMATTER = 64 * 1024


def parse_frontmatter(text: str) -> tuple[dict[str, Any], str, int]:
    """Return ``(frontmatter, body, body_start_line)``; none or invalid → ``({}, text, 1)``.

    Raises TooDeep for a block nested too deeply to read (a client may still read it).
    """
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].rstrip("\r\n").strip() != "---":
        return {}, text, 1
    for i in range(1, len(lines)):
        if lines[i].rstrip("\r\n").strip() == "---":
            block = "".join(lines[1:i])
            if len(block.encode("utf-8", errors="replace")) > MAX_FRONTMATTER:
                return {}, text, 1
            try:
                data = load_yaml(block)
            except TooDeep:
                raise
            except (ValueError, yaml.YAMLError):
                return {}, text, 1
            if data is None:
                data = {}
            if not isinstance(data, dict):
                return {}, text, 1
            return {str(k): v for k, v in data.items()}, "".join(lines[i + 1 :]), i + 2
    return {}, text, 1
