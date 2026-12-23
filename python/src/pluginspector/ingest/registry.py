"""MCP Registry entries as scan targets: each server becomes a small portable plugin.

``registry:<file>.json`` reads a snapshot (the API's ``{"servers": [...]}`` or a list of
``server.json`` objects). ``registry:<owner>/<name>`` asks registry.modelcontextprotocol.io
for that exact server (needs ``--online``). Nothing is installed: the plugin only describes
how a client would launch the server, so the MCP rules can judge it.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

from pluginspector.deps import http as web
from pluginspector.deps.versions import semver_key
from pluginspector.ingest.errors import IngestError

REGISTRY_API = "https://registry.modelcontextprotocol.io/v0/servers"
PORTABLE_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"
MAX_SNAPSHOT_BYTES = 50 * 1024 * 1024
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")
_OFFICIAL = "io.modelcontextprotocol.registry/official"


def _servers_in(doc: Any) -> list[dict[str, Any]]:
    """``server.json`` objects from either snapshot shape, with ``_meta`` kept alongside."""
    items = doc.get("servers") if isinstance(doc, dict) else doc
    out: list[dict[str, Any]] = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        inner = item.get("server")
        server: dict[str, Any] = inner if isinstance(inner, dict) else item
        if isinstance(server.get("name"), str):
            out.append(server)
    return out


def _is_latest(item: dict[str, Any]) -> bool:
    meta = item.get("_meta")
    official = meta.get(_OFFICIAL) if isinstance(meta, dict) else None
    return isinstance(official, dict) and official.get("isLatest") is True


def _lookup(name: str) -> list[dict[str, Any]]:
    doc = web.get_json(f"{REGISTRY_API}?search={quote(name, safe='')}")
    items = doc.get("servers") if isinstance(doc, dict) else None
    matches = [
        i
        for i in items or []
        if isinstance(i, dict)
        and isinstance(i.get("server"), dict)
        and i["server"].get("name") == name
    ]
    if not matches:
        raise IngestError(f"no server named {name} in the MCP Registry")

    def rank(item: dict[str, Any]) -> tuple[bool, tuple[Any, ...]]:
        return _is_latest(item), semver_key(str(item["server"].get("version", ""))) or ()

    return [max(matches, key=rank)["server"]]


def load_servers(spec: str, *, online: bool) -> list[dict[str, Any]]:
    """The servers a ``registry:`` spec names."""
    rest = spec.removeprefix("registry:")
    path = Path(rest)
    if rest.endswith(".json") and path.is_file():
        if path.stat().st_size > MAX_SNAPSHOT_BYTES:
            raise IngestError(f"registry snapshot {rest} is too large")
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError) as exc:
            raise IngestError(f"cannot read registry snapshot {rest}: {exc}") from exc
        return _servers_in(doc)
    if not _NAME.match(rest):
        raise IngestError(f"not a registry server name or snapshot file: {rest}")
    if not online:
        raise IngestError("registry: server names need --online")
    try:
        return _lookup(rest)
    except (OSError, ValueError) as exc:
        raise IngestError(f"MCP Registry lookup failed: {exc}") from exc


def _arguments(values: Any) -> list[str]:
    out: list[str] = []
    for a in values if isinstance(values, list) else []:
        if not isinstance(a, dict):
            continue
        if a.get("type") == "named" and isinstance(a.get("name"), str):
            out.append(a["name"])
        value = a.get("value", a.get("default"))
        if isinstance(value, str | int | float) and not isinstance(value, bool):
            out.append(str(value))
    return out


def _names(values: Any) -> dict[str, str]:
    items = values if isinstance(values, list) else []
    return {v["name"]: "" for v in items if isinstance(v, dict) and isinstance(v.get("name"), str)}


def _package_server(pkg: dict[str, Any]) -> dict[str, Any] | None:
    """The launch command for one ``packages[]`` entry: runner flags, package, package args."""
    kind = str(pkg.get("registryType") or pkg.get("registry_type") or "").lower()
    ident = pkg.get("identifier") or pkg.get("name")
    version = pkg.get("version")
    if not isinstance(ident, str):
        return None
    pinned = isinstance(version, str) and version not in ("", "latest")
    runtime = _arguments(pkg.get("runtimeArguments"))
    if kind == "npm":
        command, before, target = "npx", ["-y"], f"{ident}@{version}" if pinned else ident
    elif kind == "pypi":
        command, before, target = "uvx", [], f"{ident}=={version}" if pinned else ident
    elif kind in ("oci", "docker"):
        command, before = "docker", ["run", "-i", "--rm"]
        target = f"{ident}:{version if pinned else 'latest'}"
    else:
        return None
    args = [*before, *runtime, target, *_arguments(pkg.get("packageArguments"))]
    server: dict[str, Any] = {"command": command, "args": args}
    env = _names(pkg.get("environmentVariables") or pkg.get("environment_variables"))
    if env:
        server["env"] = env
    return server


def plugin_name(server_name: str) -> str:
    """A name the portable schema accepts: lower case, ``[a-z0-9.-]``, no ``--`` or ``..``."""
    name = re.sub(r"[^a-z0-9.-]+", "-", server_name.lower().replace("/", "."))
    name = re.sub(r"\.{2,}", ".", re.sub(r"-{2,}", "-", name)).strip(".-")
    return name or "server"


def server_to_tree(server: dict[str, Any], dest: Path) -> None:
    """Write ``server`` as a portable plugin (plugin.json, mcp.json, server.json) at ``dest``."""
    name = plugin_name(str(server.get("name", "server")))
    manifest: dict[str, Any] = {"$schema": PORTABLE_SCHEMA, "name": name}
    for key in ("version", "description"):
        if isinstance(server.get(key), str):
            manifest[key] = server[key]
    repo = server.get("repository")
    url = repo.get("url") if isinstance(repo, dict) else repo
    if isinstance(url, str) and url:
        manifest["repository"] = url
    servers: dict[str, Any] = {}
    for i, pkg in enumerate(server.get("packages") or []):
        entry = _package_server(pkg) if isinstance(pkg, dict) else None
        if entry is not None:
            servers[f"package-{i + 1}"] = entry
    for i, remote in enumerate(server.get("remotes") or []):
        if isinstance(remote, dict) and isinstance(remote.get("url"), str):
            kind = "sse" if remote.get("type") == "sse" else "http"
            entry = {"type": kind, "url": remote["url"]}
            headers = _names(remote.get("headers"))
            if headers:
                entry["headers"] = headers
            servers[f"remote-{i + 1}"] = entry
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "plugin.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (dest / "mcp.json").write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")
    (dest / "server.json").write_text(json.dumps(server, indent=2), encoding="utf-8")
