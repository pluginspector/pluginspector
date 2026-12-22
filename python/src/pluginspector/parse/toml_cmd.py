"""Gemini-style TOML commands."""

from __future__ import annotations

import tomllib
from typing import Any


def parse_toml_command(text: str) -> dict[str, Any]:
    doc = tomllib.loads(text)
    return {"prompt": doc.get("prompt"), "description": doc.get("description")}
