"""Settings that send package installs to a registry or index other than the public one."""

from __future__ import annotations

import configparser
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from pluginspector.deps.python import table as _table
from pluginspector.parse.safe_toml import load_toml
from pluginspector.parse.safe_yaml import load_yaml

_DEFAULT_HOSTS = {
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "pypi.org",
    "files.pythonhosted.org",
}
_NPMRC = re.compile(r"^\s*((?:@[\w.-]+:)?registry)\s*=\s*(\S+)", re.M)
_REQ_INDEX = re.compile(r"^\s*(--index-url|-i|--extra-index-url)[=\s]+(\S+)", re.M)


@dataclass(frozen=True)
class RegistryOverride:
    ecosystem: str
    setting: str
    url: str
    declared_in: str
    extra: bool


def _custom(url: str) -> bool:
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return True
    return host.lower() not in _DEFAULT_HOSTS


def _npmrc(path: str, text: str) -> list[RegistryOverride]:
    return [
        RegistryOverride("npm", m.group(1), m.group(2), path, False) for m in _NPMRC.finditer(text)
    ]


def _yarnrc(path: str, text: str) -> list[RegistryOverride]:
    try:
        doc = load_yaml(text)
    except Exception:  # noqa: BLE001 - a broken file has no overrides to report
        return []
    url = doc.get("npmRegistryServer") if isinstance(doc, dict) else None
    return [RegistryOverride("npm", "npmRegistryServer", str(url), path, False)] if url else []


def _pipconf(path: str, text: str) -> list[RegistryOverride]:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(text)
    except configparser.Error:
        return []
    out = []
    for section in parser.sections():
        for key, extra in (("index-url", False), ("extra-index-url", True)):
            for url in parser.get(section, key, fallback="").split():
                out.append(RegistryOverride("PyPI", key, url, path, extra))
    return out


def _requirements(path: str, text: str) -> list[RegistryOverride]:
    return [
        RegistryOverride("PyPI", m.group(1), m.group(2), path, m.group(1) == "--extra-index-url")
        for m in _REQ_INDEX.finditer(text)
    ]


def _pyproject(path: str, text: str) -> list[RegistryOverride]:
    try:
        doc = load_toml(text)
    except ValueError:
        return []
    tool = _table(doc, "tool")
    out = []
    uv = _table(tool, "uv")
    for idx in uv.get("index") or []:
        if isinstance(idx, dict) and isinstance(idx.get("url"), str):
            out.append(
                RegistryOverride("PyPI", "tool.uv.index", idx["url"], path, not idx.get("default"))
            )
    poetry = _table(tool, "poetry")
    for src in poetry.get("source") or []:
        if isinstance(src, dict) and isinstance(src.get("url"), str):
            primary = src.get("priority") in ("primary", "default") or src.get("default")
            out.append(
                RegistryOverride("PyPI", "tool.poetry.source", src["url"], path, not primary)
            )
    return out


def registry_overrides(path: str, text: str) -> list[RegistryOverride]:
    """Overrides in ``path`` pointing at a host that is not the public registry."""
    base = path.rsplit("/", 1)[-1].lower()
    if base == ".npmrc":
        found = _npmrc(path, text)
    elif base == ".yarnrc.yml":
        found = _yarnrc(path, text)
    elif base in ("pip.conf", "pip.ini"):
        found = _pipconf(path, text)
    elif base.startswith("requirements") and base.endswith(".txt"):
        found = _requirements(path, text)
    elif base == "pyproject.toml":
        found = _pyproject(path, text)
    else:
        found = []
    return [o for o in found if _custom(o.url)]
