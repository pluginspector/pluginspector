"""The AI-BOM: a CycloneDX 1.6 listing of what a scanned plugin is made of.

Per plugin: its components (skills, commands, hooks, agents, ...) and remaining files with
their SHA-256, its MCP servers as services, and its package dependencies as libraries with
purls and hashes. This is the scanned plugin's bill of materials; the SBOM of PluginSpector
itself ships with each release.

The output is deterministic: the same report gives the same bytes, serial number included.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import uuid
from typing import Any
from urllib.parse import quote, urlsplit

from pluginspector import __version__
from pluginspector.models import (
    Component,
    ComponentKind,
    Dependency,
    McpSpec,
    PluginReport,
    Report,
)

_Json = dict[str, Any]
_PluginParts = tuple[_Json, list[_Json], list[_Json], _Json]
_SRI = {"sha256": ("SHA-256", 32), "sha384": ("SHA-384", 48), "sha512": ("SHA-512", 64)}
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")


def _props(**values: str | None) -> list[dict[str, str]]:
    return [
        {"name": f"pluginspector:{k.replace('_', '-')}", "value": v}
        for k, v in values.items()
        if v is not None and v != ""
    ]


# RFC 3987 IRI characters: unreserved and reserved ASCII, percent-escapes, and the
# non-ASCII ranges an IRI allows (ucschar, iprivate in the query). Brackets are left out:
# the CycloneDX schema validator refuses IPv6 literals, so such a URL stays a property.
_IRI = re.compile(
    r"(?:[A-Za-z0-9\-._~:/?#@!$&'()*+,;=]|%[0-9A-Fa-f]{2}"
    r"|[\u00a0-\ud7ff\uf900-\ufdcf\ufdf0-\uffef\U00010000-\U000efffd])*"
)
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*")


def _url(value: str | None) -> str | None:
    """A value usable as a CycloneDX IRI reference, or None (kept as a property instead).

    Plugin data is hostile: anything that is not a well-formed absolute IRI, including an
    unclosed IPv6 literal or an scp-style ``git@host:path``, is refused rather than allowed
    to make the BOM invalid.
    """
    if not value or not _IRI.fullmatch(value):
        return None
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - raises ValueError for a port that is not a number
    except ValueError:
        return None
    if not _SCHEME.fullmatch(parts.scheme):
        return None
    if parts.netloc.count("@") > 1 or value.count("#") > 1:
        return None
    return value


def _hashes(integrity: str | None) -> list[dict[str, str]]:
    """``sha256:<hex>`` or an SRI string (``sha512-<base64>``) as CycloneDX hashes."""
    if not integrity:
        return []
    if integrity.startswith("sha256:") and _HEX64.fullmatch(integrity[7:]):
        return [{"alg": "SHA-256", "content": integrity[7:].lower()}]
    out = []
    for part in integrity.split():
        alg, _, b64 = part.partition("-")
        if alg not in _SRI:
            continue
        name, size = _SRI[alg]
        try:
            raw = base64.b64decode(b64.split("?")[0], validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(raw) == size:
            out.append({"alg": name, "content": raw.hex()})
    return out


def _purl(dep: Dependency) -> str | None:
    if not dep.version or dep.source != "registry":
        return None
    version = quote(dep.version, safe="")
    if dep.ecosystem == "npm":
        if dep.name.startswith("@") and "/" in dep.name:
            scope, name = dep.name.split("/", 1)
            return f"pkg:npm/{quote(scope, safe='')}/{quote(name, safe='')}@{version}"
        return f"pkg:npm/{quote(dep.name, safe='')}@{version}"
    normalized = re.sub(r"[-_.]+", "-", dep.name).lower()
    return f"pkg:pypi/{quote(normalized, safe='')}@{version}"


def _library(ref: str, dep: Dependency) -> dict[str, Any]:
    lib: dict[str, Any] = {"type": "library", "bom-ref": ref, "name": dep.name}
    if dep.version:
        lib["version"] = dep.version
    if dep.dev:
        lib["scope"] = "excluded"
    if hashes := _hashes(dep.integrity):
        lib["hashes"] = hashes
    if purl := _purl(dep):
        lib["purl"] = purl
    url = _url(dep.location)
    if url and dep.source in ("git", "url"):
        lib["externalReferences"] = [
            {"type": "vcs" if dep.source == "git" else "distribution", "url": url}
        ]
    lib["properties"] = _props(
        ecosystem=dep.ecosystem,
        declared_in=dep.declared_in,
        requirement=dep.requirement,
        location=dep.location if url is None else None,
        install_script="true" if dep.install_script else None,
    )
    return lib


def _service(ref: str, mcp: McpSpec) -> dict[str, Any]:
    service: dict[str, Any] = {"bom-ref": ref, "name": mcp.name}
    url = _url(mcp.url)
    if url:
        service["endpoints"] = [url]
    service["properties"] = _props(
        transport=mcp.transport,
        command=mcp.command,
        args=json.dumps(mcp.args) if mcp.args else None,
        url=mcp.url if url is None else None,
        pinned=None if mcp.pinned is None else str(mcp.pinned).lower(),
    )
    return service


def _plugin(n: int, pr: PluginReport) -> _PluginParts:
    """(plugin component, libraries, services, dependency-graph entry)."""
    p = pr.plugin
    ref = f"plugin:{n}:{p.name}"
    sha = {f.path: f.sha256 for f in p.files if f.sha256}
    nested: list[dict[str, Any]] = []
    covered: set[str] = set()
    services: list[dict[str, Any]] = []

    def file_hashes(path: str) -> list[dict[str, str]]:
        return [{"alg": "SHA-256", "content": sha[path]}] if path in sha else []

    for c in sorted(p.components, key=lambda c: c.id):
        if c.kind == ComponentKind.MCP_SERVER and c.mcp is not None:
            services.append(_service(f"mcp:{n}:{c.id}", c.mcp))
            continue
        nested.append(_component(f"component:{n}:{c.id}", c, file_hashes(c.location.path)))
        covered.add(c.location.path)
    for path in sorted(set(sha) - covered):
        nested.append(
            {
                "type": "file",
                "bom-ref": f"file:{n}:{path}",
                "name": path,
                "hashes": file_hashes(path),
            }
        )
    libraries: list[dict[str, Any]] = []
    direct: list[str] = []
    seen: set[str] = set()
    deps = pr.dependencies.dependencies if pr.dependencies else []
    for dep in sorted(deps, key=lambda d: (d.ecosystem, d.name, d.version or "", d.declared_in)):
        lref = f"lib:{n}:{dep.ecosystem}:{dep.name}@{dep.version or dep.location or '?'}"
        if lref in seen:
            continue
        seen.add(lref)
        libraries.append(_library(lref, dep))
        if dep.direct:
            direct.append(lref)
    plugin: dict[str, Any] = {"type": "application", "bom-ref": ref, "name": p.name}
    if p.version:
        plugin["version"] = p.version
    plugin["properties"] = _props(
        verdict=pr.risk_assessment.verdict.value,
        score=str(pr.risk_assessment.score),
        platforms=",".join(sorted(p.targets)),
    )
    if nested:
        plugin["components"] = nested
    graph = {"ref": ref, "dependsOn": sorted(direct + [s["bom-ref"] for s in services])}
    return plugin, libraries, services, graph


def _component(ref: str, c: Component, hashes: list[dict[str, str]]) -> dict[str, Any]:
    comp: dict[str, Any] = {"type": "file", "bom-ref": ref, "name": c.name}
    if hashes:
        comp["hashes"] = hashes
    comp["properties"] = _props(kind=c.kind.value, path=c.location.path)
    return comp


def to_aibom(report: Report) -> str:
    serial = uuid.uuid5(
        uuid.NAMESPACE_URL,
        "pluginspector:" + hashlib.sha256(report.model_dump_json().encode("utf-8")).hexdigest(),
    )
    tool = {"type": "application", "name": "pluginspector", "version": __version__}
    plugins, libraries, services, graph = [], [], [], []
    for n, pr in enumerate(report.plugins, start=1):
        plugin, libs, svcs, entry = _plugin(n, pr)
        plugins.append(plugin)
        libraries += libs
        services += svcs
        graph.append(entry)
    metadata: dict[str, Any] = {
        "timestamp": report.generated_at.isoformat().replace("+00:00", "Z"),
        "tools": {"components": [tool]},
    }
    components: list[dict[str, Any]]
    if len(plugins) == 1:
        metadata["component"] = plugins[0]
        components = libraries
    else:
        metadata["component"] = {"type": "application", "bom-ref": "target", "name": report.target}
        components = plugins + libraries
    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": metadata,
        "components": components,
    }
    if services:
        bom["services"] = services
    bom["dependencies"] = graph
    return json.dumps(bom, indent=2, ensure_ascii=False) + "\n"
