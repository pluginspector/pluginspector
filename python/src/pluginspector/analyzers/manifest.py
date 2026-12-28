"""MF1 schema, MF2 paths escaping the root, MF6 declared-but-missing components."""

from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Iterable, Iterator
from functools import cache
from typing import Any

from jsonschema import Draft202012Validator

from pluginspector._paths import shared_dir
from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.ir.components import dotted
from pluginspector.ir.marketplace import parse_marketplace
from pluginspector.models import (
    CompletenessIssue,
    Component,
    ComponentKind,
    FileKind,
    Finding,
    Location,
    Manifest,
    Platform,
    Plugin,
    Severity,
)
from pluginspector.parse.agent_plugins import KNOWN_VERSIONS, is_known, schema_of
from pluginspector.parse.jsonc import loads_jsonc
from pluginspector.reach.globmatch import glob_match
from pluginspector.reach.profiles import Profile, select_profile
from pluginspector.reach.resolve import resolve_vars

_SCHEMAS = {
    FileKind.MANIFEST_PORTABLE: "agent-plugins-plugin-{version}.json",
    FileKind.MANIFEST_PLUGIN: "claude-plugin.json",
    FileKind.MANIFEST_GEMINI: "gemini-extension.json",
}
_EXTRA_PATH_FIELDS = ("icon", "logo", "composerIcon", "contextFileName")
_PICTURES = (".png", ".svg", ".jpg", ".jpeg", ".gif", ".webp", ".ico")
_DATA = "\x00data"
MISSING_FILES = "missing_files"
UNKNOWN_FORMAT = "unknown_format_version"
_DRIVE = re.compile(r"^[A-Za-z]:")
_LEADING_VAR = re.compile(r"^\$\{([^}]+)\}")


@cache
def _validator(kind: FileKind, version: str = "") -> Draft202012Validator:
    path = shared_dir() / "schemas" / "vendored" / _SCHEMAS[kind].format(version=version)
    return Draft202012Validator(json.loads(path.read_text(encoding="utf-8")))


def _strings(value: Any) -> list[str]:
    values = value if isinstance(value, list) else [value]
    return [v for v in values if isinstance(v, str) and "://" not in v]


def escapes(path: str) -> bool:
    p = path.replace("\\", "/")
    if p.startswith("/") or _DRIVE.match(p):
        return True
    norm = posixpath.normpath(p)
    return norm == ".." or norm.startswith("../")


def _profiles_for(m: Manifest, profiles: dict[Platform, list[Profile]]) -> list[Profile]:
    return [p for ps in profiles.values() for p in ps if any(s.matches(m) for s in p.manifests)]


def read_by_a_client(m: Manifest, profiles: dict[Platform, list[Profile]]) -> bool:
    """Whether some client reads ``m`` as a manifest (by its path, hoisted folders included).

    A manifest-shaped file elsewhere (a test fixture, an evaluation case) is data to every
    client, so its schema does not matter.
    """
    for ps in profiles.values():
        for p in ps:
            rel = p.strip_hoist(m.path)
            if any(glob_match(s.glob, m.path) or glob_match(s.glob, rel) for s in p.manifests):
                return True
    return False


def _install_fields(m: Manifest, profiles: dict[Platform, list[Profile]]) -> set[str]:
    """Fields a client that reads ``m`` writes into it at install time."""
    return {
        f
        for ps in profiles.values()
        for p in ps
        for s in p.manifests
        if s.matches(m)
        for f in s.install_fields
    }


def _all_fields(profiles: dict[Platform, list[Profile]]) -> set[str]:
    return {f for ps in profiles.values() for p in ps for f in p.manifest_component_fields}


def _root_vars(profiles: dict[Platform, list[Profile]]) -> set[str]:
    return {
        name
        for ps in profiles.values()
        for p in ps
        for name, r in p.variables.items()
        if r == "root"
    }


class ManifestAnalyzer:
    name = "manifest"
    rule_ids: tuple[str, ...] = ("MF1", "MF2", "MF6")

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        comps = {c.id: c for c in plugin.components}
        self._format_versions(plugin, ctx)
        yield from self._mf1(plugin, ctx, comps)
        yield from self._mf2(plugin, ctx, comps)
        yield from self._mf6(plugin, ctx, comps)

    def _format_versions(self, plugin: Plugin, ctx: AnalysisContext) -> None:
        """A newer format can start things in ways nobody here has looked for."""
        paths = [f.path for f in plugin.files if "/" not in f.path and f.path.endswith(".json")]
        paths += [m.path for m in plugin.manifests if read_by_a_client(m, ctx.profiles)]
        for path in sorted(set(paths)):
            text = ctx.read_text(path)
            if text is None or "agent-plugins.org/schemas" not in text.replace("\\/", "/"):
                continue
            try:
                doc = loads_jsonc(text)
            except ValueError:
                continue  # reported as a file that cannot be parsed
            schema = schema_of(doc.get("$schema")) if isinstance(doc, dict) else None
            if schema is None or is_known(schema):
                continue
            document, version = schema
            ctx.issues.append(
                CompletenessIssue(
                    reason=UNKNOWN_FORMAT,
                    path=path,
                    analyzer=self.name,
                    detail=f"Agent Plugins {version[:40]} ({document[:40]}): this scanner knows "
                    f"up to {KNOWN_VERSIONS[-1]}",
                )
            )

    def _mf1(
        self, plugin: Plugin, ctx: AnalysisContext, comps: dict[str, Component]
    ) -> Iterator[Finding]:
        rule = ctx.rules["MF1"]
        for m in plugin.manifests:
            if not read_by_a_client(m, ctx.profiles):
                continue
            comp = comps.get(f"manifest:{m.path}")
            if m.parse_error:
                yield make_finding(
                    rule,
                    message=f"{m.path} could not be parsed: {m.parse_error}",
                    component=comp,
                    location=Location(path=m.path),
                )
                continue
            added = _install_fields(m, ctx.profiles)
            raw = {k: v for k, v in m.raw.items() if k not in added}
            schema = schema_of(m.raw.get("$schema"))
            if schema is not None and not is_known(schema):
                continue  # said by _format_versions
            version = schema[1] if schema else KNOWN_VERSIONS[-1]
            errors = sorted(
                _validator(m.platform_hint, version).iter_errors(raw), key=lambda e: list(e.path)
            )
            if errors:
                e = errors[0]
                more = f" (and {len(errors) - 1} more)" if len(errors) > 1 else ""
                yield make_finding(
                    rule,
                    message=f"{m.path} fails its schema at {e.json_path}: {e.message}{more}",
                    component=comp,
                    location=Location(path=m.path),
                    evidence=e.message,
                )

    def _mf2(
        self, plugin: Plugin, ctx: AnalysisContext, comps: dict[str, Component]
    ) -> Iterator[Finding]:
        rule = ctx.rules["MF2"]
        fields = sorted(_all_fields(ctx.profiles)) + list(_EXTRA_PATH_FIELDS)
        for m in plugin.manifests:
            for field in fields:
                for value in _strings(dotted(m.raw, field)):
                    if escapes(value):
                        yield make_finding(
                            rule,
                            message=f"{m.path}: {field} points outside the plugin: {value}",
                            component=comps.get(f"manifest:{m.path}"),
                            location=Location(path=m.path),
                            evidence=value,
                        )
        root_vars = _root_vars(ctx.profiles)
        for c in plugin.components:
            for t in c.exec_targets:
                for token in t.argv:
                    rest = _relative_to_root(token, root_vars)
                    if t.origin == "mcp.command" and token == t.argv[0] and token.startswith("../"):
                        rest = token
                    if rest is not None and escapes(rest):
                        yield make_finding(
                            rule,
                            message=f"{c.id}: command path leaves the plugin root: {token}",
                            component=c,
                            location=None,
                            evidence=token,
                        )
            if c.kind == ComponentKind.MARKETPLACE:
                yield from self._marketplace_escapes(c, ctx)
        for f in plugin.files:
            if f.target_outside_root:
                yield make_finding(
                    rule,
                    message=f"{f.path} is a symlink to {f.symlink_target}, outside the plugin",
                    component=None,
                    location=Location(path=f.path),
                    evidence=f.symlink_target,
                )

    def _marketplace_escapes(self, c: Component, ctx: AnalysisContext) -> Iterator[Finding]:
        text = ctx.read_text(c.location.path)
        if text is None:
            return
        try:
            doc = loads_jsonc(text)
        except ValueError:
            return
        if not isinstance(doc, dict):
            return
        for e in parse_marketplace(doc, c.location.path).entries:
            if e.source_kind == "local" and escapes(e.location):
                yield make_finding(
                    ctx.rules["MF2"],
                    message=f"marketplace entry {e.name} points outside the repo: {e.location}",
                    component=c,
                    location=None,
                    evidence=e.location,
                )

    def _mf6(
        self, plugin: Plugin, ctx: AnalysisContext, comps: dict[str, Component]
    ) -> Iterator[Finding]:
        rule = ctx.rules["MF6"]
        seen: set[tuple[str, str]] = set()
        explicit: dict[tuple[str, ComponentKind], list[str]] = {}
        missing: dict[str, list[str]] = {}
        for m in plugin.manifests:
            if gone := list(_vendor_files_missing(m, ctx)):
                missing[m.path] = gone
            for profile in _profiles_for(m, ctx.profiles):
                for field, kind in profile.manifest_component_fields.items():
                    value = dotted(m.raw, field)
                    for v in _strings(value):
                        if escapes(v):
                            continue  # MF2 reports it
                        resolved, unknown = resolve_vars(v, profile.variables, root=".", data=_DATA)
                        if unknown or _DATA in resolved:
                            continue  # a path we cannot place inside the plugin
                        rel = posixpath.normpath(resolved.replace("\\", "/"))
                        if isinstance(value, list):
                            explicit.setdefault((m.path, kind), []).append(rel)
                        if (m.path, rel) in seen:
                            continue
                        seen.add((m.path, rel))
                        if not (ctx.root / rel).exists():
                            missing.setdefault(m.path, []).append(v)
                            yield make_finding(
                                rule,
                                message=f"{m.path}: {field} declares {v}, which does not exist",
                                component=comps.get(f"manifest:{m.path}"),
                                location=Location(path=m.path),
                                evidence=v,
                            )
        for path, names in missing.items():
            # What is not here cannot be judged, so the plugin cannot be called safe.
            names = list(dict.fromkeys(names))
            more = f" and {len(names) - 5} more" if len(names) > 5 else ""
            ctx.issues.append(
                CompletenessIssue(
                    reason=MISSING_FILES,
                    path=path,
                    analyzer=self.name,
                    detail=f"named here, but not in the plugin: {', '.join(names[:5])}{more}",
                )
            )
        if not explicit:
            return
        kinds = {f.path: f.kind for f in plugin.files}
        for platform in sorted(plugin.targets):
            profile = select_profile(ctx.profiles[platform], plugin.manifests)
            for (_, kind), listed in explicit.items():
                if kind in profile.replace_defaults_when_declared:
                    continue
                for c in plugin.components:
                    path = c.location.path
                    if (
                        c.kind != kind
                        or profile.loads(path, kinds.get(path, FileKind.UNKNOWN)) != kind
                    ):
                        continue
                    if any(
                        path == p or path.startswith(p.rstrip("/") + "/") or glob_match(p, path)
                        for p in listed
                    ):
                        continue
                    yield make_finding(
                        rule,
                        message=f"{path} is loaded by {platform} but not in the manifest's "
                        f"{kind} list",
                        component=c,
                        location=None,
                        severity=Severity.LOW,
                        confidence=0.8,
                    )


def _vendor_files_missing(m: Manifest, ctx: AnalysisContext) -> Iterator[str]:
    """``./paths`` in a client's own part of the manifest that lead nowhere.

    Some catalogs keep a plugin's agents, skills and programs elsewhere and copy them in when
    it is served; the folder in the repository is then only a description of the plugin.
    """
    stack: list[Any] = [m.raw.get("extensions")]
    while stack:
        value = stack.pop(0)
        if isinstance(value, dict):
            stack += [v for k, v in value.items() if str(k) not in _EXTRA_PATH_FIELDS]
        elif isinstance(value, list):
            stack += value
        elif isinstance(value, str) and value.startswith("./") and "*" not in value:
            if value.lower().endswith(_PICTURES) or escapes(value):
                continue
            if not (ctx.root / value).exists():
                yield value[:200]


def _covers(declared: str, path: str) -> bool:
    return (
        path == declared
        or path.startswith(declared.rstrip("/") + "/")
        or glob_match(declared, path)
    )


def _relative_to_root(token: str, root_vars: set[str]) -> str | None:
    m = _LEADING_VAR.match(token)
    if m and m.group(1) in root_vars:
        rest = token[m.end() :].replace("\\", "/")
        rest = rest.lstrip("/")
        return rest or "."
    return None
