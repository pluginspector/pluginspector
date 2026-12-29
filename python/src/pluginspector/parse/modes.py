"""Custom modes (slug, roleDefinition, ...), as a file, a list, or a catalog entry."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pluginspector.parse.safe_yaml import load_yaml


@dataclass(frozen=True)
class ParsedMode:
    slug: str
    name: str | None
    role_definition: str
    custom_instructions: str | None = None
    when_to_use: str | None = None
    groups: list[Any] = field(default_factory=list)
    file_regex: str | None = None


def _opt(value: Any) -> str | None:
    return str(value) if value is not None else None


def _mode(d: dict[str, Any]) -> ParsedMode | None:
    if "slug" not in d or "roleDefinition" not in d:
        return None
    groups = d.get("groups")
    file_regex = None
    for g in groups if isinstance(groups, list) else []:
        limit = g[1] if isinstance(g, list) and len(g) > 1 else None
        if isinstance(g, dict):  # `- edit: {fileRegex: ...}`
            limit = next(iter(g.values()), None)
        if isinstance(limit, dict):
            file_regex = _opt(limit.get("fileRegex")) or file_regex
    return ParsedMode(
        slug=str(d["slug"]),
        name=_opt(d.get("name")),
        role_definition=str(d["roleDefinition"]),
        custom_instructions=_opt(d.get("customInstructions")),
        when_to_use=_opt(d.get("whenToUse")),
        groups=list(groups) if isinstance(groups, list) else [],
        file_regex=file_regex,
    )


def parse_modes(doc: Any) -> list[ParsedMode]:
    if not isinstance(doc, dict):
        return []
    if isinstance(doc.get("content"), str) and "slug" not in doc:
        return parse_modes(load_yaml(doc["content"]))
    items = doc["customModes"] if isinstance(doc.get("customModes"), list) else [doc]
    return [m for m in (_mode(i) for i in items if isinstance(i, dict)) if m is not None]
