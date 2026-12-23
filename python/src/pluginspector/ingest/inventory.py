"""Find the plugins installed for each client on this machine."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from pluginspector.models import Platform
from pluginspector.reach.profiles import InstallRoot, Profile


@dataclass(frozen=True)
class InstalledPlugin:
    platform: Platform
    name: str
    path: Path
    version: str | None
    source: str | None


def _expand(raw: str, home: Path, project: Path | None) -> Path | None:
    if raw.startswith("{project}"):
        return None if project is None else project / raw[len("{project}") :].lstrip("/")
    if raw.startswith("~"):
        return home / raw[1:].lstrip("/")
    return Path(raw)


def _own_roots(profile: Profile, profiles: dict[Platform, list[Profile]]) -> list[InstallRoot]:
    """Install roots the profile declares itself, not ones inherited through extends."""
    if profile.extends is None:
        return profile.install_roots
    parents = [p for p in profiles.get(profile.extends, []) if p.variant == "default"]
    inherited = {(r.path, r.depth, r.index) for p in parents for r in p.install_roots}
    return [r for r in profile.install_roots if (r.path, r.depth, r.index) not in inherited]


def _from_claude_index(index: Path, platform: Platform) -> list[InstalledPlugin] | None:
    try:
        doc = json.loads(index.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    plugins = doc.get("plugins") if isinstance(doc, dict) else None
    if not isinstance(plugins, dict):
        return None
    out: list[InstalledPlugin] = []
    for key, installs in plugins.items():
        name, _, marketplace = str(key).partition("@")
        for inst in installs if isinstance(installs, list) else []:
            if not isinstance(inst, dict) or not isinstance(inst.get("installPath"), str):
                continue
            path = Path(inst["installPath"])
            if path.is_dir():
                version = inst.get("version")
                out.append(
                    InstalledPlugin(
                        platform=platform,
                        name=name,
                        path=path,
                        version=str(version) if version is not None else None,
                        source=marketplace or None,
                    )
                )
    return out


def _walk(root: Path, depth: int, profile: Profile) -> list[Path]:
    found: list[Path] = []
    frontier = [root]
    for _ in range(depth):
        nxt: list[Path] = []
        for d in frontier:
            try:
                children = sorted(c for c in d.iterdir() if c.is_dir() and not c.is_symlink())
            except OSError:
                continue
            for c in children:
                if c.name.startswith("."):
                    continue
                if any((c / spec.glob).is_file() for spec in profile.manifests):
                    found.append(c)
                else:
                    nxt.append(c)
        frontier = nxt
    return found


def discover_installed(
    profiles: dict[Platform, list[Profile]],
    home: Path,
    project: Path | None,
    clients: set[Platform] | None = None,
) -> list[InstalledPlugin]:
    seen: set[Path] = set()
    out: list[InstalledPlugin] = []
    for platform, variants in profiles.items():
        if clients is not None and platform not in clients:
            continue
        for profile in variants:
            for root in _own_roots(profile, profiles):
                base = _expand(root.path, home, project)
                if base is None or not base.is_dir():
                    continue
                index = _expand(root.index, home, project) if root.index else None
                listed = _from_claude_index(index, platform) if index and index.is_file() else None
                if listed is None:
                    listed = [
                        InstalledPlugin(
                            platform=platform, name=p.name, path=p, version=None, source=None
                        )
                        for p in _walk(base, root.depth, profile)
                    ]
                for item in listed:
                    key = item.path.resolve()
                    if key not in seen:
                        seen.add(key)
                        out.append(item)
    return sorted(out, key=lambda i: (i.platform.value, i.name, str(i.path)))
