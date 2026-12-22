"""Python manifests and locks: requirements*.txt, pyproject.toml, uv.lock, poetry.lock."""

from __future__ import annotations

import posixpath
import re
import tomllib
from collections.abc import Callable
from typing import Any

from pluginspector.deps.npm import ReadResult, Source
from pluginspector.models import CompletenessIssue, Dependency

_NAME = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*(.*)$")
_EXACT = re.compile(r"^===?\s*([^\s,*;]+)$")
_HASH = re.compile(r"--hash[=\s]+sha256:([0-9a-fA-F]{64})")
_OPTION = re.compile(r"\s--?[a-z][\w-]*(?:[=\s]+\S+)?")
_EGG = re.compile(r"[#&]egg=([A-Za-z0-9._-]+)")
_VCS = ("git+", "hg+", "svn+", "bzr+")
_INCLUDES = ("-r", "--requirement", "-c", "--constraint")
_EDITABLE = ("-e", "--editable")
_POETRY_OPS = set("^~<>=!*,|")


def normalize_pypi(name: str) -> str:
    """PEP 503 normalized project name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def table(d: dict[str, Any], key: str) -> dict[str, Any]:
    v = d.get(key)
    return v if isinstance(v, dict) else {}


def _issue(reason: str, path: str, detail: str | None = None) -> CompletenessIssue:
    return CompletenessIssue(reason=reason, path=path, analyzer="deps", detail=detail)


def _dep(
    name: str,
    path: str,
    *,
    version: str | None = None,
    requirement: str | None = None,
    source: Source = "registry",
    location: str | None = None,
    direct: bool = True,
    dev: bool = False,
    integrity: str | None = None,
) -> Dependency:
    registry = source == "registry"
    return Dependency(
        ecosystem="PyPI",
        name=normalize_pypi(name) if registry or not name.startswith((".", "/")) else name,
        version=version,
        requirement=requirement or None,
        source=source,
        location=location,
        declared_in=path,
        direct=direct,
        dev=dev,
        integrity=integrity,
    )


def _name_from_url(url: str) -> str:
    if m := _EGG.search(url):
        return m.group(1)
    base = posixpath.basename(url.split("#")[0].split("?")[0].split("@")[0].rstrip("/"))
    if base.endswith(".whl"):
        return base.split("-")[0]
    for ext in (".tar.gz", ".tar.bz2", ".zip", ".tgz", ".git"):
        if base.endswith(ext):
            base = base[: -len(ext)]
            return base.rpartition("-")[0] or base if ext != ".git" else base
    return base


def _url_source(url: str) -> Source:
    if url.startswith(_VCS):
        return "git"
    if url.startswith(("http://", "https://")):
        return "url"
    return "path"


def parse_requirement(line: str, path: str, *, dev: bool = False) -> Dependency | None:
    """One PEP 508 requirement or pip requirement-file line (options already split off)."""
    integrity = None
    if m := _HASH.search(line):
        integrity = f"sha256:{m.group(1).lower()}"
    line = _OPTION.sub("", f" {line}").strip()
    if not line:
        return None
    if line.startswith(_VCS) or line.startswith(("http://", "https://")):
        return _dep(_name_from_url(line), path, source=_url_source(line), location=line, dev=dev)
    local_file = "@" not in line and line.endswith((".whl", ".tar.gz", ".zip"))
    if line.startswith((".", "/")) or local_file:
        return _dep(line, path, source="path", location=line, dev=dev)
    m = _NAME.match(line)
    if not m:
        return None
    name, rest = m.group(1), m.group(3).split(";", 1)[0].strip()
    if rest.startswith("@"):
        url = rest[1:].strip()
        return _dep(name, path, source=_url_source(url), location=url, dev=dev)
    exact = _EXACT.match(rest.replace(" ", ""))
    return _dep(
        name,
        path,
        version=exact.group(1) if exact else None,
        requirement=rest,
        dev=dev,
        integrity=integrity,
    )


def _logical_lines(text: str) -> list[str]:
    joined = re.sub(r"\\\r?\n", " ", text)
    out = []
    for raw in joined.splitlines():
        line = re.sub(r"(^|\s)#.*$", "", raw).strip()
        if line:
            out.append(line)
    return out


def read_requirements(path: str, text: str, read_text: Callable[[str], str | None]) -> ReadResult:
    deps: list[Dependency] = []
    issues: list[CompletenessIssue] = []
    seen = {path}

    def walk(current: str, body: str) -> None:
        for line in _logical_lines(body):
            head, _, arg = line.partition(" ")
            if "=" in head and head.startswith("--"):
                head, _, arg = head.partition("=")
            arg = arg.strip()
            if head in _INCLUDES:
                target = posixpath.normpath(posixpath.join(posixpath.dirname(current), arg))
                if target in seen:
                    continue
                seen.add(target)
                content = None if target.startswith("../") else read_text(target)
                if content is None:
                    issues.append(_issue("unresolved_include", target))
                else:
                    walk(target, content)
                continue
            if head in _EDITABLE:
                line = arg
            elif head.startswith("-"):
                continue
            if dep := parse_requirement(line, current):
                deps.append(dep)

    walk(path, text)
    return deps, issues


def _toml(path: str, text: str) -> tuple[dict[str, Any] | None, list[CompletenessIssue]]:
    try:
        return tomllib.loads(text), []
    except (tomllib.TOMLDecodeError, ValueError, RecursionError) as exc:
        return None, [_issue("parse_failed", path, str(exc)[:200])]


def _poetry_dep(name: str, spec: Any, path: str, dev: bool) -> Dependency | None:
    if name.lower() == "python":
        return None
    if isinstance(spec, list):
        spec = spec[0] if spec else ""
    if isinstance(spec, dict):
        for key, source in (("git", "git"), ("url", "url"), ("path", "path")):
            if isinstance(spec.get(key), str):
                return _dep(name, path, source=source, location=spec[key], dev=dev)  # type: ignore[arg-type]
        spec = spec.get("version", "")
    spec = str(spec).strip()
    exact = spec if spec and not _POETRY_OPS & set(spec) else None
    if spec.startswith("=="):
        exact = spec[2:].strip()
    return _dep(name, path, version=exact, requirement=spec, dev=dev)


def read_pyproject(path: str, text: str) -> ReadResult:
    doc, issues = _toml(path, text)
    if doc is None:
        return [], issues
    deps: list[Dependency] = []
    project = table(doc, "project")
    groups: list[tuple[Any, bool]] = [(project.get("dependencies"), False)]
    optional = project.get("optional-dependencies")
    groups += [(v, True) for v in (optional.values() if isinstance(optional, dict) else [])]
    dep_groups = doc.get("dependency-groups")
    groups += [(v, True) for v in (dep_groups.values() if isinstance(dep_groups, dict) else [])]
    for items, dev in groups:
        for item in items if isinstance(items, list) else []:
            if isinstance(item, str) and (d := parse_requirement(item, path, dev=dev)):
                deps.append(d)
    poetry = table(table(doc, "tool"), "poetry")
    tables: list[tuple[Any, bool]] = [
        (poetry.get("dependencies"), False),
        (poetry.get("dev-dependencies"), True),
    ]
    pgroups = poetry.get("group")
    for group in pgroups.values() if isinstance(pgroups, dict) else []:
        if isinstance(group, dict):
            tables.append((group.get("dependencies"), True))
    for section, dev in tables:
        for name, spec in section.items() if isinstance(section, dict) else []:
            if d := _poetry_dep(str(name), spec, path, dev):
                deps.append(d)
    return deps, issues


def _first_hash(entry: dict[str, Any]) -> str | None:
    candidates: list[Any] = [entry.get("sdist"), *(entry.get("wheels") or [])]
    candidates += list(entry.get("files") or [])
    for c in candidates:
        h = c.get("hash") if isinstance(c, dict) else None
        if isinstance(h, str) and h.startswith("sha256:"):
            return h.lower()
    return None


def _locked_packages(path: str, text: str, kind: str) -> ReadResult:
    doc, issues = _toml(path, text)
    if doc is None:
        return [], issues
    deps = []
    for entry in doc.get("package") or []:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            continue
        name, version = entry["name"], str(entry.get("version", "")) or None
        src = table(entry, "source")
        source: Source = "registry"
        location = None
        if kind == "uv":
            if any(k in src for k in ("editable", "directory", "virtual", "path")):
                where = next(
                    str(src[k]) for k in ("editable", "directory", "virtual", "path") if k in src
                )
                if where in (".", ""):
                    continue
                source, location = "path", where
            elif isinstance(src.get("git"), str):
                source, location = "git", src["git"]
            elif isinstance(src.get("url"), str):
                source, location = "url", src["url"]
        else:
            ptype = src.get("type")
            if ptype in ("git", "url", "directory", "file"):
                source = {"git": "git", "url": "url"}.get(ptype, "path")  # type: ignore[assignment]
                location = str(src.get("url") or "") or None
        deps.append(
            _dep(
                name,
                path,
                version=version if source == "registry" else None,
                source=source,
                location=location,
                direct=False,
                dev=entry.get("category") == "dev",
                integrity=_first_hash(entry),
            )
        )
    return deps, issues


def read_uv_lock(path: str, text: str) -> ReadResult:
    return _locked_packages(path, text, "uv")


def read_poetry_lock(path: str, text: str) -> ReadResult:
    return _locked_packages(path, text, "poetry")
