"""Marketplace catalogs (Claude, Codex, Copilot) and their plugin sources."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pluginspector.models import MarketplaceEntry

_NOT_FETCHED = "remote source not fetched (use --follow-sources)"


@dataclass
class Marketplace:
    name: str
    path: str
    entries: list[MarketplaceEntry] = field(default_factory=list)


def _opt(d: dict[str, Any], key: str) -> str | None:
    v = d.get(key)
    return str(v) if v is not None else None


def _entry(mp: str, item: dict[str, Any], plugin_root: str | None) -> MarketplaceEntry | None:
    name = item.get("name")
    src = item.get("source")
    if not isinstance(name, str) or src is None:
        return None
    policy = item.get("policy")
    installation = _opt(policy, "installation") if isinstance(policy, dict) else None
    base: dict[str, Any] = {
        "marketplace": mp,
        "name": name,
        "version": _opt(item, "version"),
        "policy_installation": installation,
    }
    if isinstance(src, str):
        location = src
        if plugin_root and not src.startswith(("./", "../", "/")):
            location = f"{plugin_root.rstrip('/')}/{src}"
        return MarketplaceEntry(**base, source_kind="local", location=location)
    if not isinstance(src, dict):
        return None
    kind = src.get("source")
    ref, sha = _opt(src, "ref"), _opt(src, "sha")
    if kind == "local" and isinstance(src.get("path"), str):
        return MarketplaceEntry(**base, source_kind="local", location=src["path"])
    if kind == "github" and isinstance(src.get("repo"), str):
        return MarketplaceEntry(
            **base, source_kind="github", location=src["repo"], ref=ref, sha=sha
        )
    if kind == "url" and isinstance(src.get("url"), str):
        return MarketplaceEntry(**base, source_kind="url", location=src["url"], ref=ref, sha=sha)
    if kind in ("git-subdir", "git") and isinstance(src.get("url"), str):
        path = src.get("path")
        location = f"{src['url']}//{path}" if isinstance(path, str) else src["url"]
        source_kind = "git-subdir" if isinstance(path, str) else "git"
        return MarketplaceEntry(
            **base, source_kind=source_kind, location=location, ref=ref, sha=sha
        )
    if kind == "npm" and isinstance(src.get("package"), str):
        base["version"] = _opt(src, "version") or base["version"]
        return MarketplaceEntry(**base, source_kind="npm", location=src["package"])
    return None


def parse_marketplace(doc: dict[str, Any], path: str) -> Marketplace:
    name = str(doc.get("name", path))
    meta = doc.get("metadata")
    plugin_root = _opt(meta, "pluginRoot") if isinstance(meta, dict) else None
    plugins = doc.get("plugins")
    entries = []
    for item in plugins if isinstance(plugins, list) else []:
        if isinstance(item, dict) and (e := _entry(name, item, plugin_root)) is not None:
            entries.append(e)
    return Marketplace(name=name, path=path, entries=entries)


def marketplace_root(marketplace_file: Path) -> Path:
    """The repository root a marketplace file's relative sources are resolved from."""
    parent = marketplace_file.parent
    for marker in (".claude-plugin", ".github", ".agents"):
        for p in (parent, *parent.parents):
            if p.name == marker:
                return p.parent
    return parent


def expand_marketplace(
    repo_root: Path, mp: Marketplace
) -> tuple[list[tuple[MarketplaceEntry, Path]], list[str]]:
    out: list[tuple[MarketplaceEntry, Path]] = []
    errors: list[str] = []
    root = repo_root.resolve()
    for e in mp.entries:
        if e.source_kind != "local":
            errors.append(f"{e.name}: {_NOT_FETCHED}")
            continue
        rel = os.path.normpath(e.location.replace("\\", "/"))
        target = (root / rel).resolve()
        if os.path.isabs(rel) or (target != root and root not in target.parents):
            errors.append(f"{e.name}: source path escapes marketplace root")
            continue
        out.append((e, repo_root / rel))
    return out, errors
