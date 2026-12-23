"""A nesting limit for parsed plugin data.

The scanner walks parsed JSON, YAML and TOML recursively in many places. A document nested
deeper than any real configuration is refused at parse time, so no later walk can exhaust
the stack (a crafted plugin must not crash the scan).
"""

from __future__ import annotations

from typing import Any

MAX_DEPTH = 100
TOO_DEEP = "too_deeply_nested"


class TooDeep(ValueError):
    """Nested deeper than MAX_DEPTH (or than the parser's own recursion allows)."""


def check_depth(value: Any, limit: int = MAX_DEPTH) -> None:
    """Raise ValueError when lists and mappings in ``value`` nest deeper than ``limit``."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict):
            children: Any = item.values()
        elif isinstance(item, list | tuple):
            children = item
        else:
            continue
        if depth >= limit:
            raise TooDeep(f"too deeply nested (more than {limit} levels)")
        stack.extend((child, depth + 1) for child in children)
