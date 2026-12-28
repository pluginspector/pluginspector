"""Agent Plugins (agent-plugins.org): which document of which version a file says it is."""

from __future__ import annotations

import re
from typing import Any

KNOWN_VERSIONS = ("1.0.0", "1.1.0")
KNOWN_DOCUMENTS = ("plugin", "mcp", "hooks")
_SCHEMA = re.compile(r"agent-plugins\.org/schemas/([^/\s\"']+)/([\w-]+)\.schema")


def schema_of(value: Any) -> tuple[str, str] | None:
    """``(document, version)`` of a ``$schema`` value, such as ``("hooks", "1.1.0")``."""
    m = _SCHEMA.search(value) if isinstance(value, str) else None
    return (m.group(2), m.group(1)) if m else None


def is_known(schema: tuple[str, str]) -> bool:
    return schema[0] in KNOWN_DOCUMENTS and schema[1] in KNOWN_VERSIONS
