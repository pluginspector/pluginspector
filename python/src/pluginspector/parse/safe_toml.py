"""TOML loading for plugin content: a parse error, never a crash, on hostile nesting."""

from __future__ import annotations

import tomllib
from typing import Any

from pluginspector.parse.depth import TooDeep, check_depth


def load_toml(text: str) -> dict[str, Any]:
    """``tomllib.loads``; raises ValueError (TOMLDecodeError is one) on any bad document."""
    try:
        doc = tomllib.loads(text)
    except RecursionError:
        raise TooDeep("invalid TOML: too deeply nested") from None
    check_depth(doc)
    return doc
