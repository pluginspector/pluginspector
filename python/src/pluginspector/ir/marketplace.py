"""Marketplace catalogs (Claude, Codex, Copilot) and their plugin sources."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pluginspector.models import FileKind, Manifest, MarketplaceEntry
from pluginspector.reach.profiles import ENTRY_STANDS_FOR

_NOT_FETCHED = "remote source not fetched (use --follow-sources)"

# Fields of an entry that a client reads as if they stood in the plugin's own manifest
# (code.claude.com/docs/en/plugins/marketplace-reference).
_COMBINED = ("commands", "agents", "skills", "hooks", "outputStyles", "themes")
_MANIFEST_ONLY = ("mcpServers", "lspServers", "workflows", "monitors", "experimental")
_ABOUT = ("name", "version", "description")
# The event given to a command the client runs to fetch the plugin, before any hook.
FETCH_EVENT = "Install"


@dataclass
class Marketplace:
    name: str
    path: str
    entries: list[MarketplaceEntry] = field(default_factory=list)


def _opt(d: dict[str, Any], key: str) -> str | None:
    v = d.get(key)
    return str(v) if v is not None else None


def _fetch_commands(item: dict[str, Any], src: Any) -> list[str]:
    """Commands the client runs on the user's computer just to get the plugin."""
    out = [item.get("headersHelper")]
    if isinstance(src, dict) and src.get("source") == "command":
        out.append(src.get("command"))
    return [c for c in out if isinstance(c, str) and c.strip()]


def _declares(item: dict[str, Any], src: Any) -> dict[str, Any]:
    """What the entry itself makes a client load or run, as manifest fields."""
    out = {k: item[k] for k in (*_COMBINED, *_MANIFEST_ONLY) if item.get(k)}
    if commands := _fetch_commands(item, src):
        fetch = {FETCH_EVENT: [{"hooks": [{"type": "command", "command": c} for c in commands]}]}
        own = out.get("hooks", [])
        out["hooks"] = [*(own if isinstance(own, list) else [own]), fetch]
    return {**{k: item[k] for k in _ABOUT if k in item}, **out} if out else {}


def entry_manifest(
    entry: MarketplaceEntry, path: str, has_manifest: bool, fetched: bool = True
) -> Manifest | None:
    """The entry read as a manifest, or None when it declares nothing.

    ``path`` is the marketplace file. With a manifest of its own, a plugin takes only some
    fields from Claude's marketplace entry; without one, the entry is the manifest.
    """
    if path not in ENTRY_STANDS_FOR:
        return None
    raw = dict(entry.declares)
    if has_manifest:
        ignored = _MANIFEST_ONLY if path.startswith(".claude-plugin/") else ()
        raw = {k: v for k, v in raw.items() if k not in (*ignored, *_ABOUT)}
    if not fetched:  # its files are not here to be looked for
        raw = {k: v for k, v in raw.items() if k in _ABOUT or _inline(v)}
    if not any(k not in _ABOUT for k in raw):
        return None
    return Manifest(
        platform_hint=FileKind.MANIFEST_PLUGIN,
        path=path,
        raw=raw,
        name=None if has_manifest else entry.name,
        version=None if has_manifest else entry.version,
    )


def _inline(value: Any) -> bool:
    return isinstance(value, dict) or (
        isinstance(value, list) and any(isinstance(v, dict) for v in value)
    )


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
        "declares": _declares(item, src),
    }
    if isinstance(src, str):
        location = src
        if plugin_root and not src.startswith(("./", "../", "/")):
            location = f"{plugin_root.rstrip('/')}/{src}"
        return MarketplaceEntry(**base, source_kind="local", location=location)
    if not isinstance(src, dict):
        return MarketplaceEntry(**base, source_kind="other", location=str(src)[:200])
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
    if kind == "archive" and isinstance(src.get("url"), str):
        return MarketplaceEntry(
            **base, source_kind="archive", location=src["url"], sha=_opt(src, "sha256")
        )
    if kind == "command" and isinstance(src.get("command"), str):
        return MarketplaceEntry(**base, source_kind="command", location=src["command"])
    # A source this scanner does not know: listed all the same, as not scanned.
    return MarketplaceEntry(**base, source_kind="other", location=str(kind)[:200])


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


def is_root(entry: MarketplaceEntry) -> bool:
    """The entry's plugin is the marketplace repository itself."""
    path = os.path.normpath(entry.location.replace("\\", "/"))
    return entry.source_kind == "local" and path == "."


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
