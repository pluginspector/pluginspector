"""Split Markdown into YAML frontmatter and body."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import yaml

from pluginspector.parse.depth import TooDeep
from pluginspector.parse.safe_yaml import load_yaml

MAX_FRONTMATTER = 64 * 1024
# Fields that start programs or grant tools. They are read even when the rest of the block does
# not parse here: a client's YAML reader may be more forgiving than this one.
ACTIVE_FIELDS = ("hooks", "allowed-tools")
_ACTIVE = re.compile(rf"(?m)^[\"']?({'|'.join(ACTIVE_FIELDS)})[\"']?[ \t]*:")
# YAML 1.1, which this reader speaks, ends a line at these; what clients use (1.2) does not.
_NOT_NEWLINES = str.maketrans({"\u2028": " ", "\u2029": " ", "\x85": " "})
_TOP_LEVEL = re.compile(r"(?m)^(?=[^\s#-])")


@dataclass
class Frontmatter:
    data: dict[str, Any]
    body: str
    body_line: int = 1
    raw: str = ""
    # Fields of ACTIVE_FIELDS that are there but could not be read.
    unread: list[str] = field(default_factory=list)

    def line_of(self, key: str) -> int:
        """The file line a field starts on; 1 when it cannot be told."""
        m = re.search(rf"(?m)^[\"']?{re.escape(key)}[\"']?[ \t]*:", self.raw)
        return self.raw.count("\n", 0, m.start()) + 2 if m else 1


def _active_fields(raw: str) -> tuple[dict[str, list[Any]], list[str]]:
    """Every value the active fields are given, each read on its own, and those not readable."""
    found: dict[str, list[Any]] = {}
    unread: list[str] = []
    for part in _TOP_LEVEL.split(raw):
        m = _ACTIVE.match(part)
        if m is None:
            continue
        key = m.group(1)
        try:
            value = load_yaml(part)
        except (ValueError, yaml.YAMLError):  # TooDeep is a ValueError
            unread.append(key)
            continue
        if isinstance(value, dict) and value.get(key) is not None:
            found.setdefault(key, []).append(value[key])
    return found, unread


def read_frontmatter(text: str) -> Frontmatter:
    """The frontmatter of ``text``. None, or one that does not parse: no fields, all body.

    Raises TooDeep for a block nested too deeply to read (a client may still read it).
    """
    # Only a newline ends a line here: str.splitlines() also breaks at U+2028 and form feeds,
    # so a `---` behind one would end the block early for us and not for the client.
    lines = text.removeprefix("\ufeff").split("\n")
    if lines[0].strip() != "---":
        return Frontmatter({}, text)
    end = next((i for i in range(1, len(lines)) if lines[i].rstrip() == "---"), None)
    if end is None:
        return Frontmatter({}, text)
    raw = ("\n".join(lines[1:end]) + "\n").translate(_NOT_NEWLINES)
    named = list(dict.fromkeys(_ACTIVE.findall(raw)))
    if len(raw.encode("utf-8", errors="replace")) > MAX_FRONTMATTER:
        return Frontmatter({}, text, raw=raw, unread=named)
    try:
        data = load_yaml(raw)
    except TooDeep:
        raise
    except (ValueError, yaml.YAMLError):
        data = False
    if data is None:
        data = {}
    if not isinstance(data, dict):
        found, unread = _active_fields(raw)
        merged = {k: v[0] if len(v) == 1 else v for k, v in found.items()}
        return Frontmatter(merged, text, raw=raw, unread=unread)
    fields = {str(k): v for k, v in data.items()}
    if len(_ACTIVE.findall(raw)) > len(named):
        # A field given twice: YAML readers disagree on which one counts, so all of them do.
        found, _ = _active_fields(raw)
        fields.update({k: v for k, v in found.items() if len(v) > 1})
    return Frontmatter(fields, "\n".join(lines[end + 1 :]), end + 2, raw)


def parse_frontmatter(text: str) -> tuple[dict[str, Any], str, int]:
    """``(frontmatter, body, body_start_line)``; none or invalid → ``({}, text, 1)``."""
    fm = read_frontmatter(text)
    return (fm.data if fm.body_line > 1 else {}), fm.body, fm.body_line
