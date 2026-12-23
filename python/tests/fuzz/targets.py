"""Fuzz targets: bytes in, the real parser called, only its declared errors swallowed.

Shared by the Hypothesis properties (``test_properties.py``) and the atheris harness
(``atheris_main.py``). Any exception a target lets through is a parser bug.
"""

from __future__ import annotations

import contextlib
import tempfile
from collections.abc import Callable
from pathlib import Path

from pluginspector.ingest.archive import extract_archive
from pluginspector.ingest.errors import IngestError
from pluginspector.ingest.limits import IngestLimits
from pluginspector.models import FileKind
from pluginspector.parse.depth import TooDeep
from pluginspector.parse.hooks import parse_hooks
from pluginspector.parse.jsonc import loads_jsonc
from pluginspector.parse.manifest import parse_manifest
from pluginspector.parse.markdown import parse_frontmatter
from pluginspector.parse.mcp import parse_mcp
from pluginspector.parse.safe_yaml import load_yaml
from pluginspector.parse.toml_cmd import parse_toml_command

_LIMITS = IngestLimits(max_files=200, max_total_bytes=1 << 20, max_file_bytes=1 << 18)


def _text(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def jsonc(data: bytes) -> None:
    with contextlib.suppress(ValueError):
        loads_jsonc(_text(data))


def yaml_(data: bytes) -> None:
    import yaml

    with contextlib.suppress(ValueError, yaml.YAMLError):
        load_yaml(_text(data))


def toml_command(data: bytes) -> None:
    with contextlib.suppress(ValueError):
        parse_toml_command(_text(data))


def frontmatter(data: bytes) -> None:
    with contextlib.suppress(TooDeep):
        parse_frontmatter(_text(data))


def _doc(data: bytes) -> object:
    try:
        return loads_jsonc(_text(data))
    except ValueError:
        return None


def hooks(data: bytes) -> None:
    parse_hooks(_doc(data))


def mcp(data: bytes) -> None:
    parse_mcp(_doc(data))


def manifest(data: bytes) -> None:
    parse_manifest(".claude-plugin/plugin.json", FileKind.MANIFEST_PLUGIN, data)


def _archive(suffix: str, data: bytes) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / f"a{suffix}"
        archive.write_bytes(data)
        with contextlib.suppress(IngestError):
            extract_archive(archive, Path(tmp) / "dest", _LIMITS)


def zip_(data: bytes) -> None:
    _archive(".zip", data)


def tar(data: bytes) -> None:
    _archive(".tar.gz" if data[:2] == b"\x1f\x8b" else ".tar", data)


TARGETS: dict[str, Callable[[bytes], None]] = {
    "jsonc": jsonc,
    "yaml": yaml_,
    "toml_command": toml_command,
    "frontmatter": frontmatter,
    "hooks": hooks,
    "mcp": mcp,
    "manifest": manifest,
    "zip": zip_,
    "tar": tar,
}
