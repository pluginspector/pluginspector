"""Work out, per target client, which components are loaded and whether they run on their own."""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pluginspector.classify.kinds import PROSE_KINDS, compatible
from pluginspector.ir.components import HEADERS_HELPER, HOST, dotted
from pluginspector.models import (
    Component,
    ComponentKind,
    ExecTarget,
    FileKind,
    Manifest,
    Platform,
    Plugin,
    Reach,
)
from pluginspector.reach.globmatch import glob_match
from pluginspector.reach.profiles import Profile, select_profile
from pluginspector.reach.references import (
    BEHIND_RUNNER,
    Follower,
    add_started,
    follow_references,
    mentions,
)
from pluginspector.reach.resolve import command_paths, resolve_vars

_RANK = {Reach.NOT_LOADED: 0, Reach.ON_DEMAND: 1, Reach.AUTO_RUN: 2}
_DATA_DIR = "${PLUGIN_DATA_DIR}"
_EXTENSION_ENTRIES = tuple(f"extension.{ext}" for ext in ("mjs", "cjs", "js"))
EXTENSION = "extension"  # script metadata: a program the client starts by itself


def _norm(p: str) -> str:
    p = p.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


@dataclass
class _Declared:
    """What a client's recognized manifests declare, per component kind."""

    paths: dict[ComponentKind, list[str]] = field(default_factory=dict)
    inline: set[tuple[str, str]] = field(default_factory=set)  # (manifest path, field)
    inline_kinds: set[ComponentKind] = field(default_factory=set)

    def kinds(self) -> set[ComponentKind]:
        return set(self.paths) | self.inline_kinds

    def covers(self, kind: ComponentKind, path: str) -> bool:
        for d in self.paths.get(kind, []):
            if (d.endswith("/") and path.startswith(d)) or path == d or glob_match(d, path):
                return True
        return False


def _declared(profile: Profile, manifests: list[Manifest]) -> _Declared:
    out = _Declared()
    own = [m for m in manifests if any(s.matches(m) for s in profile.manifests)]
    for m in own:
        for key, kind in profile.manifest_component_fields.items():
            value: Any = dotted(m.raw, key)
            if value is None:
                continue
            if kind == ComponentKind.SCRIPT and key == "extensions":
                out.paths.setdefault(kind, []).extend(_extension_globs(value))
                continue
            if kind == ComponentKind.COMMAND and isinstance(value, dict):
                # {"name": {"source": path} | {"content": text}}
                entries = [v for v in value.values() if isinstance(v, dict)]
                sources = [str(v["source"]) for v in entries if isinstance(v.get("source"), str)]
                out.paths.setdefault(kind, []).extend(_norm(p) for p in sources)
                value = [v for v in entries if "source" not in v]
            values = value if isinstance(value, list) else [value]
            for v in values:
                if isinstance(v, str):
                    out.paths.setdefault(kind, []).append(_norm(v))
                elif isinstance(v, dict):
                    out.inline.add((m.path, key))
                    out.inline_kinds.add(kind)
    return out


def _extension_globs(value: Any) -> list[str]:
    """Entry files of the extension folders a manifest names: str, list or {"paths": …}.

    In a portable manifest the same field holds vendor data, which names no folder here.
    """
    if isinstance(value, dict):
        value = value.get("paths")
    out = []
    for v in value if isinstance(value, list) else [value]:
        if isinstance(v, str):
            folder = _norm(v).rstrip("/")
            out += [f"{folder}/{e}" for e in _EXTENSION_ENTRIES]
            out += [f"{folder}/*/{e}" for e in _EXTENSION_ENTRIES]
    return out


def _reach_for(kind: ComponentKind, profile: Profile) -> Reach:
    if kind in profile.auto_run_kinds:
        if kind == ComponentKind.HOOK and profile.hooks_gate != "none":
            return Reach.ON_DEMAND
        return Reach.AUTO_RUN
    return Reach.ON_DEMAND


def _starts(path: str, profile: Profile, declared: _Declared) -> bool:
    """Whether the client starts this program by itself."""
    globs = [*profile.auto_run_scripts]
    if profile.auto_run_scripts:
        globs += declared.paths.get(ComponentKind.SCRIPT, [])
    return any(glob_match(g, path) for g in globs)


def _loaded_kind(
    c: Component, file_kind: FileKind, profile: Profile, declared: _Declared
) -> ComponentKind | None:
    inline_field = c.metadata.get("inline_field")
    if inline_field is not None:
        return c.kind if (c.location.path, inline_field) in declared.inline else None
    path = profile.strip_hoist(c.location.path)
    for kind in declared.paths:
        if compatible(file_kind, kind) and declared.covers(kind, path):
            return kind
    default = profile.loads(c.location.path, file_kind)
    if default in profile.replace_defaults_when_declared and default in declared.kinds():
        return None
    return default


def _hosted_reach(host: Component | None, platform: Platform, profile: Profile) -> Reach:
    """A hook in a skill's frontmatter runs once the skill is used, if the client reads it."""
    if host is None or host.loaded_by.get(platform, Reach.NOT_LOADED) == Reach.NOT_LOADED:
        return Reach.NOT_LOADED
    return Reach.ON_DEMAND if host.kind in profile.frontmatter_hooks else Reach.NOT_LOADED


def _rekind(c: Component, kind: ComponentKind) -> None:
    """Where a client loads Markdown from says what it is; its frontmatter only suggests it."""
    if kind == c.kind or kind == ComponentKind.DOC or c.kind not in PROSE_KINDS:
        return
    if any(r != Reach.NOT_LOADED for r in c.loaded_by.values()):
        return  # another target already settled it
    old = f"{c.kind.value}."
    for b in c.text_blocks:
        if b.origin.startswith(old):
            b.origin = f"{kind.value}.{b.origin[len(old) :]}"
    c.kind = kind


def _raise(c: Component, platform: Platform, reach: Reach) -> None:
    current = c.loaded_by.get(platform, Reach.NOT_LOADED)
    if _RANK[reach] > _RANK[current]:
        c.loaded_by[platform] = reach


def _beside(path: str, command: str, root: Path) -> list[str]:
    """Files of the skill's own folder that a hook in its frontmatter names."""
    folder = path.rpartition("/")[0]
    if not folder:
        return []
    named = [f"./{m}" for m in mentions(command)]
    return [f"{folder}/{rel}" for rel in command_paths(named, root / folder)]


def _behind_runner(c: Component, t: ExecTarget, walker: Follower) -> None:
    """`npm start` names no file: record the command line and the files it stands for."""
    bases = [""]
    if c.metadata.get(HOST) is not None:
        bases.append(c.location.path.rpartition("/")[0])
    if t.cwd:
        bases = [*walker.runners.folders_named(t.cwd, [""]), *bases]
        for word in t.argv:
            for path in walker.runners.files_named(word, bases):
                if path not in t.resolved_paths:
                    t.resolved_paths.append(path)
    line = t.command if c.hook is not None or t.origin == HEADERS_HELPER else shlex.join(t.argv)
    add_started(c, walker.runners.follow(line, bases))


def compute_reach(plugin: Plugin, root: Path, profiles: dict[Platform, list[Profile]]) -> None:
    root_abs = root.resolve()
    kinds = {f.path: f.kind for f in plugin.files}
    by_path: dict[str, list[Component]] = {}
    for c in plugin.components:
        by_path.setdefault(c.location.path, []).append(c)
    by_id = {c.id: c for c in plugin.components}
    walker = Follower(plugin, root_abs)
    for c in plugin.components:
        for t in list(c.exec_targets):
            _behind_runner(c, t, walker)
    for platform in sorted(plugin.targets):
        profile = select_profile(profiles[platform], plugin.manifests)
        declared = _declared(profile, plugin.manifests)
        for c in plugin.components:
            hosted = c.metadata.get(HOST)
            if not plugin.manifests and hosted is not None:
                c.loaded_by[platform] = Reach.ON_DEMAND
                continue
            if not plugin.manifests:  # nothing says what loads: assume everything does
                c.loaded_by[platform] = _reach_for(c.kind, profile)
                continue
            if hosted is not None:  # its host comes first in the list, so is settled already
                c.loaded_by[platform] = _hosted_reach(by_id.get(hosted), platform, profile)
                continue
            file_kind = kinds.get(c.location.path, FileKind.UNKNOWN)
            kind = _loaded_kind(c, file_kind, profile, declared)
            if kind is None:
                c.loaded_by[platform] = Reach.NOT_LOADED
                continue
            _rekind(c, kind)
            c.loaded_by[platform] = _reach_for(kind, profile)
            if kind == ComponentKind.SCRIPT and _starts(path := c.location.path, profile, declared):
                c.loaded_by[platform] = Reach.AUTO_RUN
                c.metadata[EXTENSION] = path.split("/")[-2] if "/" in path else plugin.name
        for c in [c for c in plugin.components if c.loaded_by.get(platform) != Reach.NOT_LOADED]:
            reach = c.loaded_by[platform]
            for t in c.exec_targets:
                argv: list[str] = []
                missing: set[str] = set()
                for token in t.argv:
                    resolved, unresolved = resolve_vars(
                        token, profile.variables, str(root_abs), _DATA_DIR
                    )
                    argv.append(resolved)
                    missing.update(unresolved)
                if missing and t.origin != BEHIND_RUNNER:  # a shell fills in `${PORT}`
                    t.unresolved[platform] = sorted(missing)
                if t.origin == BEHIND_RUNNER:
                    paths = list(t.resolved_paths)
                else:
                    paths = [*t.resolved_paths, *command_paths(argv, root_abs)]
                if c.metadata.get(HOST) is not None:
                    paths += _beside(c.location.path, t.command, root_abs)
                for rel in paths:
                    if rel not in t.resolved_paths:
                        t.resolved_paths.append(rel)
                    for target in by_path.get(rel, []):
                        if target.metadata.get("inline_field") is None:
                            _raise(target, platform, reach)
                            if c.id not in target.referenced_by:
                                target.referenced_by.append(c.id)
    follow_references(plugin, walker, _raise)
