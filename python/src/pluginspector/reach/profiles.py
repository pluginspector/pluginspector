"""Client profiles: data that says what each client loads, from where, and when."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from pluginspector._paths import shared_dir
from pluginspector.classify.kinds import compatible
from pluginspector.models import ComponentKind, FileKind, Manifest, Platform
from pluginspector.parse.agent_plugins import schema_of
from pluginspector.reach.globmatch import glob_match

_PORTABLE_SCHEMA = "agent-plugins.org/schemas"
# A marketplace entry can declare components itself; the client reads it like this manifest.
ENTRY_STANDS_FOR = {
    ".claude-plugin/marketplace.json": ".claude-plugin/plugin.json",
    ".github/plugin/marketplace.json": "plugin.json",
    ".plugin/marketplace.json": "plugin.json",
    "marketplace.json": "plugin.json",
}


class ManifestSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    glob: str
    kind: FileKind
    schema_rule: Literal["required", "forbidden", "any"] = Field("any", alias="schema")
    # Top-level fields the client itself writes into the manifest when it installs a plugin:
    # not part of the schema, and not the author's doing.
    install_fields: list[str] = []

    def matches(self, manifest: Manifest) -> bool:
        path = ENTRY_STANDS_FOR.get(manifest.path, manifest.path)
        if not glob_match(self.glob, path):
            return False
        has_schema = _PORTABLE_SCHEMA in str(manifest.raw.get("$schema", ""))
        if self.schema_rule == "required":
            return has_schema
        if self.schema_rule == "forbidden":
            return not has_schema
        return True


class InstallRoot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    depth: int
    index: str | None = None


class Profile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    platform: Platform
    variant: str = "default"
    extends: Platform | None = None
    manifests: list[ManifestSpec]
    components: dict[ComponentKind, list[str]]
    # Loaded as well, from these places, when the plugin has a portable manifest.
    portable_components: dict[ComponentKind, list[str]] = {}
    manifest_component_fields: dict[str, ComponentKind] = {}
    replace_defaults_when_declared: set[ComponentKind] = set()
    auto_run_kinds: set[ComponentKind]
    # Programs the client starts by itself, by path (Copilot's extensions).
    auto_run_scripts: list[str] = []
    # Components whose own frontmatter may declare hooks this client runs.
    frontmatter_hooks: set[ComponentKind] = set()
    variables: dict[str, Literal["root", "data", "sep"]]
    hooks_gate: Literal["none", "trust", "setting"] = "none"
    hoist_dirs: list[str] = []
    install_roots: list[InstallRoot] = []

    def strip_hoist(self, path: str) -> str:
        for d in self.hoist_dirs:
            prefix = d.rstrip("/") + "/"
            if path.startswith(prefix):
                return path[len(prefix) :]
        return path

    def loads(self, path: str, file_kind: FileKind) -> ComponentKind | None:
        """The component kind this client loads ``path`` as by default, if any."""
        rel = self.strip_hoist(path)
        for spec in self.manifests:
            if glob_match(spec.glob, rel) and compatible(file_kind, ComponentKind.MANIFEST):
                return ComponentKind.MANIFEST
        for kind, globs in self.components.items():
            if compatible(file_kind, kind) and any(glob_match(g, rel) for g in globs):
                return kind
        return None

    def matches_manifests(self, manifests: list[Manifest]) -> bool:
        return any(spec.matches(m) for spec in self.manifests for m in manifests)


def _merge(parent: Any, child: Any) -> Any:
    if isinstance(parent, dict) and isinstance(child, dict):
        out = dict(parent)
        for k, v in child.items():
            out[k] = _merge(parent[k], v) if k in parent else v
        return out
    if isinstance(parent, list) and isinstance(child, list):
        merged = list(parent)
        for item in child:
            if item not in merged:
                merged.append(item)
        return merged
    return child


def _resolve(
    key: tuple[str, str], raw: dict[tuple[str, str], dict[str, Any]], seen: tuple[str, ...]
) -> dict[str, Any]:
    doc = raw[key]
    parent = doc.get("extends")
    if parent is None:
        return doc
    if parent in seen:
        raise ValueError("profile extends cycle")
    pkey = (str(parent), "default")
    if pkey not in raw:
        raise ValueError(f"profile extends unknown platform: {parent}")
    base = {k: v for k, v in _resolve(pkey, raw, (*seen, parent)).items() if k != "variant"}
    base.pop("extends", None)
    return dict(_merge(base, doc))


def load_profiles(directory: Path | None = None) -> dict[Platform, list[Profile]]:
    directory = directory or shared_dir() / "profiles"
    raw: dict[tuple[str, str], dict[str, Any]] = {}
    for path in sorted(directory.glob("*.yaml")):
        doc = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.SafeLoader)  # noqa: S506
        if not isinstance(doc, dict):
            raise ValueError(f"profile is not a mapping: {path.name}")
        raw[(str(doc.get("platform")), str(doc.get("variant", "default")))] = doc
    out: dict[Platform, list[Profile]] = {}
    for key in raw:
        profile = Profile.model_validate(_resolve(key, raw, (key[0],)))
        out.setdefault(profile.platform, []).append(profile)
    for profiles in out.values():
        profiles.sort(key=lambda p: (p.variant != "default", p.variant))
    return out


def _with_portable(p: Profile, manifests: list[Manifest]) -> Profile:
    if not p.portable_components:
        return p
    if not any(m.path == "plugin.json" and schema_of(m.raw.get("$schema")) for m in manifests):
        return p
    components = _merge(p.components, p.portable_components)
    return p.model_copy(update={"components": components})


def select_profile(candidates: list[Profile], manifests: list[Manifest]) -> Profile:
    for p in candidates:
        if p.matches_manifests(manifests):
            return _with_portable(p, manifests)
    for p in candidates:
        if p.variant == "default":
            return p
    return candidates[0]
