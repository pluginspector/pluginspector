"""Every dependency and registry override in a plugin, read once."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from pluginspector.deps.launchers import launched_package
from pluginspector.deps.npm import (
    ReadResult,
    read_package_json,
    read_package_lock,
    read_pnpm_lock,
    read_yarn_lock,
)
from pluginspector.deps.python import (
    read_poetry_lock,
    read_pyproject,
    read_requirements,
    read_uv_lock,
)
from pluginspector.deps.registries import RegistryOverride, registry_overrides
from pluginspector.models import CompletenessIssue, Dependency, Plugin

LOCKFILES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "uv.lock",
        "poetry.lock",
    }
)
REGISTRY_FILES = frozenset({".npmrc", ".yarnrc.yml", "pip.conf", "pip.ini"})


@dataclass
class Collected:
    dependencies: list[Dependency] = field(default_factory=list)
    overrides: list[RegistryOverride] = field(default_factory=list)
    issues: list[CompletenessIssue] = field(default_factory=list)
    lockfiles: set[str] = field(default_factory=set)
    manifests: set[str] = field(default_factory=set)


def _reader(
    base: str, read_text: Callable[[str], str | None]
) -> Callable[[str, str], ReadResult] | None:
    if base in ("package-lock.json", "npm-shrinkwrap.json"):
        return read_package_lock
    if base == "package.json":
        return read_package_json
    if base == "pnpm-lock.yaml":
        return read_pnpm_lock
    if base == "yarn.lock":
        return read_yarn_lock
    if base == "pyproject.toml":
        return read_pyproject
    if base == "uv.lock":
        return read_uv_lock
    if base == "poetry.lock":
        return read_poetry_lock
    if base.startswith("requirements") and base.endswith(".txt"):
        return lambda path, text: read_requirements(path, text, read_text)
    return None


def collect(plugin: Plugin, read_text: Callable[[str], str | None]) -> Collected:
    out = Collected()
    seen: set[tuple[str, str]] = set()

    def add(dep: Dependency) -> None:
        k = (dep.key + (dep.location or ""), dep.declared_in)
        if k not in seen:
            seen.add(k)
            out.dependencies.append(dep)

    for f in plugin.files:
        if f.is_symlink or "node_modules" in f.path.split("/"):
            continue
        base = f.path.rsplit("/", 1)[-1]
        reader = _reader(base, read_text)
        registry_file = base in REGISTRY_FILES or reader is not None
        if reader is None and not registry_file:
            continue
        text = read_text(f.path)
        if text is None:
            if reader is not None:
                out.issues.append(
                    CompletenessIssue(reason="too_large", path=f.path, analyzer="deps")
                )
            continue
        out.overrides += registry_overrides(f.path, text)
        if reader is None:
            continue
        deps, issues = reader(f.path, text)
        out.issues += issues
        for d in deps:
            add(d)
        if base in LOCKFILES:
            out.lockfiles.add(f.path)
        else:
            out.manifests.add(f.path)
    for c in plugin.components:
        declared = c.location.path
        if c.mcp is not None and (
            dep := launched_package(c.mcp.command, list(c.mcp.args), declared)
        ):
            add(dep)
        for t in c.exec_targets:
            if t.argv and (dep := launched_package(t.argv[0], t.argv[1:], declared)):
                add(dep)
    return out
