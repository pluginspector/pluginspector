"""Plugin manifests (any client)."""

from __future__ import annotations

from pluginspector.models import FileKind, Manifest
from pluginspector.parse.jsonc import loads_jsonc


def parse_manifest(path: str, kind: FileKind, data: bytes) -> Manifest:
    try:
        raw = loads_jsonc(data.decode("utf-8", errors="replace"))
    except ValueError as exc:
        return Manifest(
            platform_hint=kind, path=path, raw={}, name=None, version=None, parse_error=str(exc)
        )
    if not isinstance(raw, dict):
        return Manifest(
            platform_hint=kind,
            path=path,
            raw={},
            name=None,
            version=None,
            parse_error="manifest is not a JSON object",
        )
    name, version = raw.get("name"), raw.get("version")
    return Manifest(
        platform_hint=kind,
        path=path,
        raw=raw,
        name=str(name) if name is not None else None,
        version=str(version) if version is not None else None,
    )
