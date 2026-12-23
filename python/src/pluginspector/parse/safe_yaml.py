"""YAML loading that refuses alias bombs and unsafe tags."""

from __future__ import annotations

from typing import Any

import yaml

from pluginspector.parse.depth import MAX_DEPTH, TooDeep, check_depth

MAX_ALIASES = 100


def _surely_too_deep(text: str) -> bool:
    """A cheap upper bound on nesting, checked before PyYAML (quadratic on deep flows).

    Brackets are counted even inside quotes, so the bound can only overestimate: a document
    it refuses may be legitimate but absurd; one it accepts cannot nest deeper than allowed
    through flow collections. Block nesting needs indentation, bounded per line.
    """
    depth = 0
    for ch in text:
        if ch in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                return True
        elif ch in "]}" and depth:
            depth -= 1
    for line in text.splitlines():
        rest = line.lstrip(" ")
        indent = len(line) - len(rest)
        while rest.startswith(("- ", "? ", ": ")):
            indent += 2
            rest = rest[2:].lstrip(" ")
        if indent > 4 * MAX_DEPTH:
            return True
    return False


def load_yaml(text: str) -> Any:
    if _surely_too_deep(text):
        raise TooDeep("yaml_too_deep")
    try:
        aliases = 0
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent):
                aliases += 1
                if aliases > MAX_ALIASES:
                    raise ValueError("yaml_too_complex")
        value = yaml.load(text, Loader=yaml.SafeLoader)  # noqa: S506 - SafeLoader
    except yaml.constructor.ConstructorError as exc:
        raise ValueError("yaml_unsafe_tag") from exc
    except RecursionError:
        raise TooDeep("yaml_too_deep") from None
    check_depth(value)
    return value
