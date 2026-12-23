"""Gemini-style TOML commands."""

from __future__ import annotations

from typing import Any

from pluginspector.parse.safe_toml import load_toml


def parse_toml_command(text: str) -> dict[str, Any]:
    doc = load_toml(text)
    return {"prompt": doc.get("prompt"), "description": doc.get("description")}
