"""npm manifests and lockfiles: package.json, package-lock.json, pnpm-lock.yaml, yarn.lock."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from typing import Any, Literal

import yaml

from pluginspector.models import CompletenessIssue, Dependency
from pluginspector.parse.jsonc import loads_jsonc
from pluginspector.parse.safe_yaml import load_yaml

ReadResult = tuple[list[Dependency], list[CompletenessIssue]]
Source = Literal["registry", "git", "url", "path"]

LIFECYCLE_SCRIPTS = frozenset(
    {"preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare"}
)
_SECTIONS = (("dependencies", False), ("optionalDependencies", False), ("devDependencies", True))
_EXACT = re.compile(r"^=?v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]*)?)$")
_GH_SHORTHAND = re.compile(r"^[\w.-]+/[\w.-]+(?:#.*)?$")
_GIT_PREFIXES = ("git+", "git://", "github:", "gitlab:", "bitbucket:", "gist:")
_PATH_PREFIXES = ("file:", "link:", "workspace:", "portal:", "./", "../", "/", "~")


class _Bad(Exception):
    pass


def _issue(path: str, exc: BaseException) -> CompletenessIssue:
    return CompletenessIssue(
        reason="parse_failed", path=path, analyzer="deps", detail=str(exc)[:200] or None
    )


def _guard(path: str, fn: Callable[[], list[Dependency]]) -> ReadResult:
    try:
        deps = fn()
    except (_Bad, ValueError, yaml.YAMLError, RecursionError) as exc:
        return [], [_issue(path, exc)]
    seen: set[tuple[str, str | None, str | None]] = set()
    out: list[Dependency] = []
    for d in deps:
        k = (d.name, d.version, d.location)
        if k not in seen:
            seen.add(k)
            out.append(d)
    return out, []


def _dict(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _Bad(f"{what} is not an object")
    return value


def split_name_version(spec: str) -> tuple[str, str]:
    """``@s/a@1.2.3`` → (``@s/a``, ``1.2.3``); the ``@`` of a scope is not a separator."""
    at = spec.find("@", 1)
    return (spec, "") if at < 0 else (spec[:at], spec[at + 1 :])


def classify_spec(spec: str) -> tuple[Source, str | None, str | None]:
    """(source, exact version, location) of a package.json version spec."""
    s = spec.strip()
    if s.startswith(_GIT_PREFIXES) or s.endswith(".git") or _GH_SHORTHAND.match(s):
        return "git", None, s
    if s.startswith(("http://", "https://")):
        return "url", None, s
    if s.startswith(_PATH_PREFIXES):
        return "path", None, s
    m = _EXACT.match(s)
    return "registry", (m.group(1) if m else None), None


def _from_spec(name: str, spec: str, path: str, dev: bool) -> Dependency:
    if spec.startswith("npm:"):
        name, spec = split_name_version(spec[4:])
    source, version, location = classify_spec(spec)
    return Dependency(
        ecosystem="npm",
        name=name,
        version=version,
        requirement=spec,
        source=source,
        location=location,
        declared_in=path,
        direct=True,
        dev=dev,
    )


def read_package_json(path: str, text: str) -> ReadResult:
    def run() -> list[Dependency]:
        doc = _dict(loads_jsonc(text), "package.json")
        deps = []
        for section, dev in _SECTIONS:
            for name, spec in (doc.get(section) or {}).items():
                if isinstance(name, str) and isinstance(spec, str):
                    deps.append(_from_spec(name, spec, path, dev))
        return deps

    return _guard(path, run)


def install_scripts(text: str) -> dict[str, str]:
    """Lifecycle scripts npm runs when the package is installed."""
    try:
        doc = loads_jsonc(text)
    except ValueError:
        return {}
    scripts = doc.get("scripts") if isinstance(doc, dict) else None
    if not isinstance(scripts, dict):
        return {}
    return {k: v for k, v in scripts.items() if k in LIFECYCLE_SCRIPTS and isinstance(v, str) and v}


def _locked_source(version: str, resolved: str | None) -> tuple[Source, str | None, str | None]:
    """(source, exact version, location) of a lockfile entry."""
    for value in (version, resolved or ""):
        if value.startswith(("git+", "git://", "github:")):
            return "git", None, value
        if value.startswith(("file:", "link:")):
            return "path", None, value
    if version.startswith(("http://", "https://")):
        return "url", None, version
    return "registry", version or None, None


def _locked(
    name: str, entry: dict[str, Any], path: str, direct: bool, dev: bool | None = None
) -> Dependency:
    version = str(entry.get("version", ""))
    resolved = entry.get("resolved")
    source, exact, location = _locked_source(
        version, resolved if isinstance(resolved, str) else None
    )
    integrity = entry.get("integrity")
    return Dependency(
        ecosystem="npm",
        name=name,
        version=exact,
        source=source,
        location=location,
        declared_in=path,
        direct=direct,
        dev=bool(entry.get("dev")) if dev is None else dev,
        install_script=bool(entry.get("hasInstallScript") or entry.get("requiresBuild")),
        integrity=integrity if isinstance(integrity, str) else None,
    )


def _v1(tree: dict[str, Any], path: str) -> Iterator[Dependency]:
    for name, entry in tree.items():
        if isinstance(entry, dict):
            yield _locked(name, entry, path, direct=False)
            children = entry.get("dependencies")
            if isinstance(children, dict):
                yield from _v1(children, path)


def read_package_lock(path: str, text: str) -> ReadResult:
    def run() -> list[Dependency]:
        doc = _dict(loads_jsonc(text), "package-lock.json")
        packages = doc.get("packages")
        if isinstance(packages, dict):
            raw_root = packages.get("")
            root: dict[str, Any] = raw_root if isinstance(raw_root, dict) else {}
            direct_names = {
                n for s, _ in _SECTIONS for n in (root.get(s) or {}) if isinstance(n, str)
            }
            out = []
            for key, entry in packages.items():
                if not key or not isinstance(entry, dict) or entry.get("link"):
                    continue
                name = str(entry.get("name") or key.rpartition("node_modules/")[2])
                top = key == f"node_modules/{name}"
                out.append(_locked(name, entry, path, direct=top and name in direct_names))
            return out
        tree = doc.get("dependencies")
        return list(_v1(tree, path)) if isinstance(tree, dict) else []

    return _guard(path, run)


def _pnpm_key(key: str) -> tuple[str, str]:
    k = key.lstrip("/").split("(", 1)[0]
    if "@" in k[1:]:
        name, version = split_name_version(k)
    else:  # pnpm 5: /name/1.2.3 or /@s/name/1.2.3
        name, _, version = k.rpartition("/")
    return name, version.split("_", 1)[0]


def read_pnpm_lock(path: str, text: str) -> ReadResult:
    def run() -> list[Dependency]:
        doc = _dict(load_yaml(text), "pnpm-lock.yaml")
        importers = doc.get("importers")
        root = importers.get(".") if isinstance(importers, dict) else doc
        root = root if isinstance(root, dict) else {}
        direct_names = {
            n
            for s in ("dependencies", "devDependencies", "optionalDependencies")
            for n in (root.get(s) or {})
        }
        out = []
        for key, entry in (doc.get("packages") or {}).items():
            if not isinstance(key, str):
                continue
            entry = entry if isinstance(entry, dict) else {}
            name, version = _pnpm_key(key)
            raw_res = entry.get("resolution")
            res: dict[str, Any] = raw_res if isinstance(raw_res, dict) else {}
            src: dict[str, Any] = {"version": version, "dev": entry.get("dev"), **entry}
            src["version"] = version
            if isinstance(res.get("integrity"), str):
                src["integrity"] = res["integrity"]
            if isinstance(res.get("tarball"), str) and not version[:1].isdigit():
                src["version"] = res["tarball"]
            if isinstance(res.get("repo"), str):
                src["resolved"] = "git+" + res["repo"]
            out.append(_locked(name, src, path, direct=name in direct_names))
        return out

    return _guard(path, run)


def _yarn_berry(path: str, text: str) -> list[Dependency]:
    doc = _dict(load_yaml(text), "yarn.lock")
    out = []
    for key, entry in doc.items():
        if key == "__metadata" or not isinstance(entry, dict) or not isinstance(key, str):
            continue
        first = key.split(",")[0].strip().strip('"')
        name, _ = split_name_version(first)
        resolution = str(entry.get("resolution", ""))
        protocol = split_name_version(resolution)[1].partition(":")[0]
        if protocol in ("workspace", "portal", "link", "file"):
            continue
        version = str(entry.get("version", ""))
        resolved = None if protocol in ("npm", "patch", "") else resolution
        checksum = entry.get("checksum")
        dep = _locked(name, {"version": version, "resolved": resolved}, path, direct=False)
        if isinstance(checksum, str):
            dep = dep.model_copy(update={"integrity": checksum})
        out.append(dep)
    return out


_YARN_FIELD = re.compile(r'^\s+(version|resolved|integrity)\s+"?([^"]*)"?\s*$')


def _yarn_classic(path: str, text: str) -> list[Dependency]:
    out = []
    name: str | None = None
    fields: dict[str, str] = {}

    def flush() -> None:
        if name is not None and "version" in fields:
            out.append(_locked(name, dict(fields), path, direct=False))

    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            flush()
            first = line.rstrip(":").split(",")[0].strip().strip('"')
            name, fields = split_name_version(first)[0], {}
            continue
        m = _YARN_FIELD.match(line)
        if m and name is not None:
            fields[m.group(1)] = m.group(2)
    flush()
    return out


def read_yarn_lock(path: str, text: str) -> ReadResult:
    berry = "__metadata:" in text
    return _guard(path, lambda: _yarn_berry(path, text) if berry else _yarn_classic(path, text))
