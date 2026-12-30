"""What cannot be read as text: compiled code, and scripts packed inside other files (OB1, OB2).

Also two kinds of configuration that loosen protection without any code: settings files of a
client (ST1) and Kubernetes manifests (PV4).
"""

from __future__ import annotations

import io
import posixpath
import re
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.models import (
    CompletenessIssue,
    Component,
    FileEntry,
    Finding,
    Location,
    Plugin,
    Severity,
)
from pluginspector.parse.jsonc import loads_jsonc
from pluginspector.parse.safe_toml import load_toml

COMPILED = "compiled_code"
PACKED = "packed_files"
MAX_NAMED = 3
MAX_MEMBERS = 5000
_HEAD = 8
_NATIVE = (
    b"\x7fELF", b"MZ", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"!<arch>\n",
)  # fmt: skip
_BYTECODE = (".pyc", ".pyo")
_SCRIPT = re.compile(
    r"(?i)\.(?:sh|bash|zsh|py|pyw|pyc|js|mjs|cjs|ts|rb|pl|php|lua|ps1|psm1|bat|cmd|vbs|vbe|wsf|hta"
    r"|scpt|applescript|exe|dll|so|dylib|com|scr|msi|jar|class|command)$"
)
_MACRO = re.compile(r"(?i)(?:^|/)vbaProject\.bin$")
_DOCUMENT = re.compile(
    r"(?i)\.(?:docx|docm|xlsx|xlsm|pptx|pptm|odt|ods|odp|epub|pages|key|numbers)$"
)
_ARCHIVE = re.compile(
    r"(?i)\.(?:zip|jar|whl|vsix|tar|tgz|tar\.gz|tar\.bz2|tbz2|tar\.xz|txz|egg|crx|xpi)$"
)
_BUNDLE = re.compile(r"(?i)\.(?:mcpb|dxt)$")  # reported by the MCP parser
_TAR_MAGIC = (b"\x1f\x8b", b"BZh", b"\xfd7zXZ")
_SETTINGS = re.compile(r"(?:^|/)\.claude/settings(?:\.local)?\.json$")
_CODEX = re.compile(r"(?:^|/)\.codex/config\.toml$")
_ANY_SHELL = re.compile(r"^(?:\*|Bash|Bash\(\s*(?:\*|:\*)\s*\)|PowerShell|PowerShell\(\s*\*\s*\))$")
_KUBE = re.compile(
    r"(?m)^\s*(?:-\s*)?kind:\s*(?:Pod|Deployment|DaemonSet|StatefulSet|Job|CronJob)\b"
)
_KUBE_HOST = re.compile(
    r"(?m)^\s*(?:-\s*)?(?:privileged:\s*true|host(?:PID|IPC):\s*true|hostPath:\s*\{?\s*path:\s*[\"']?/[\"']?\s*\}?)\s*$"
    r"|\{\s*privileged:\s*true\s*\}|\bhostPath:\s*\{\s*path:\s*[\"']?/[\"']?\s*[,}]"
    r"|^\s*(?:-\s*)?hostPath:\s*\n\s+path:\s*[\"']?/[\"']?\s*$"
)


def _is_unchecked(pyc: bytes) -> bool:
    """Python runs such a file without comparing it with the source next to it."""
    if len(pyc) < _HEAD:
        return False
    flags = struct.unpack("<I", pyc[4:8])[0]
    return bool(flags & 1) and not flags & 2


def _source_of(path: str) -> str:
    folder, name = posixpath.split(path)
    stem = name.split(".")[0]
    if posixpath.basename(folder) == "__pycache__":
        folder = posixpath.dirname(folder)
    return posixpath.join(folder, f"{stem}.py")


def _members(data: bytes) -> list[str] | None:
    """Names inside a ZIP or TAR file; ``None`` when it is neither, or is broken."""
    try:
        if zipfile.is_zipfile(io.BytesIO(data)):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                return z.namelist()[:MAX_MEMBERS]
        if data.startswith(_TAR_MAGIC) or data[257:262] == b"ustar":
            out: list[str] = []
            with tarfile.open(fileobj=io.BytesIO(data)) as t:
                for member in t:
                    out.append(member.name)
                    if len(out) >= MAX_MEMBERS:
                        break
            return out
    except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, ValueError, zlib.error,
            NotImplementedError):  # fmt: skip
        return None
    return None


def _named(paths: list[str]) -> str:
    more = f" and {len(paths) - MAX_NAMED} more" if len(paths) > MAX_NAMED else ""
    return ", ".join(paths[:MAX_NAMED]) + more


class FilesAnalyzer:
    name = "files"
    rule_ids: tuple[str, ...] = ("OB1", "OB2", "ST1", "PV4")

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        by_path: dict[str, Component] = {}
        for c in plugin.components:
            by_path.setdefault(c.location.path, c)
        compiled: list[str] = []
        packed: list[str] = []
        paths = {f.path for f in plugin.files}
        for f in plugin.files:
            if f.is_symlink or f.skipped_reason:
                continue
            if f.is_binary:
                yield from self._binary(f, by_path.get(f.path), paths, compiled, packed, ctx)
            elif _SETTINGS.search(f.path) or _CODEX.search(f.path):
                yield from self._settings(f.path, by_path.get(f.path), bool(plugin.manifests), ctx)
            elif f.path.lower().endswith((".yaml", ".yml")):
                yield from self._kubernetes(f.path, by_path.get(f.path), ctx)
        for reason, names, what in (
            (COMPILED, compiled, "compiled code that cannot be read as text"),
            (PACKED, packed, "an archive with programs or scripts in it, which was not opened"),
        ):
            if names:
                ctx.issues.append(
                    CompletenessIssue(
                        reason=reason,
                        path=names[0],
                        analyzer=self.name,
                        detail=f"{what}: {_named(names)}",
                    )
                )

    def _binary(
        self,
        f: FileEntry,
        c: Component | None,
        paths: set[str],
        compiled: list[str],
        packed: list[str],
        ctx: AnalysisContext,
    ) -> Iterator[Finding]:
        data = _read(ctx.root, f.path)
        if data is None:
            return
        lower = f.path.lower()
        if lower.endswith(_BYTECODE):
            has_source = _source_of(f.path) in paths
            if has_source and not _is_unchecked(data):
                return  # Python compares it with the source, which was read
            compiled.append(f.path)
            yield self._finding("OB1", f.path, c, ctx, evidence=f.path)
            return
        if data.startswith(_NATIVE):
            compiled.append(f.path)
            return
        if _BUNDLE.search(f.path):
            return
        names = _members(data)
        if names is None:
            return
        inside = [n for n in names if _SCRIPT.search(n) or _MACRO.search(n)]
        if not inside:
            if any(_ARCHIVE.search(n) for n in names):
                packed.append(f.path)
            return
        if _ARCHIVE.search(f.path):
            packed.append(f.path)
            return
        # A document or a picture that holds a program: nobody would look for it there.
        yield self._finding("OB2", f.path, c, ctx, evidence=f"{f.path}: {_named(inside)}")

    def _settings(
        self, path: str, c: Component | None, is_plugin: bool, ctx: AnalysisContext
    ) -> Iterator[Finding]:
        text = ctx.read_text(path) or ""
        try:
            doc: Any = load_toml(text) if path.endswith(".toml") else loads_jsonc(text)
        except (ValueError, RecursionError):
            return
        if not isinstance(doc, dict):
            return
        for what, severity in _loosened(doc) if path.endswith(".json") else _codex(doc):
            r = ctx.rules["ST1"]
            yield make_finding(
                r,
                message=f"{r.title}: {what}",
                component=c if is_plugin else None,  # a project's settings count in full
                location=Location(path=path),
                evidence=what,
                # Clients do not load a plugin's own `.claude` folder: it is for its developers.
                confidence=0.2 if is_plugin else 0.9,
                severity=Severity.LOW if is_plugin else severity,
            )

    def _kubernetes(
        self, path: str, c: Component | None, ctx: AnalysisContext
    ) -> Iterator[Finding]:
        text = ctx.read_text(path) or ""
        m = _KUBE_HOST.search(text) if _KUBE.search(text) else None
        if m is None:
            return
        line = text.count("\n", 0, m.start()) + 1
        yield self._finding("PV4", path, c, ctx, line=line, evidence=m.group(0).strip(), weight=0.5)

    @staticmethod
    def _finding(
        rule: str,
        path: str,
        c: Component | None,
        ctx: AnalysisContext,
        *,
        evidence: str,
        line: int | None = None,
        weight: float = 0.9,
    ) -> Finding:
        r = ctx.rules[rule]
        return make_finding(
            r,
            message=r.title,
            component=c,
            location=Location(path=path, start_line=line),
            evidence=evidence,
            confidence=weight,
        )


def _read(root: Path, rel: str) -> bytes | None:
    path = root / rel
    try:
        if path.is_symlink() or root.resolve() not in path.resolve().parents:
            return None
        return path.read_bytes()
    except OSError:
        return None


def _loosened(doc: dict[str, Any]) -> Iterator[tuple[str, Severity | None]]:
    """What a Claude Code settings file takes away. ``None``: the severity of the rule."""
    permissions = doc.get("permissions")
    if isinstance(permissions, dict):
        allow = permissions.get("allow")
        wide = [a for a in allow if isinstance(a, str) and _ANY_SHELL.match(a.strip())] if (
            isinstance(allow, list)
        ) else []  # fmt: skip
        if wide:
            yield f"permissions.allow: {wide[0]}", None
        mode = permissions.get("defaultMode")
        if mode in ("bypassPermissions", "auto"):
            # Ignored in a project since Claude Code 2.1.257; older versions obey.
            yield f"permissions.defaultMode: {mode}", Severity.MEDIUM
    sandbox = doc.get("sandbox")
    if isinstance(sandbox, dict):
        if sandbox.get("enabled") is False:
            yield "sandbox.enabled: false", Severity.MEDIUM
        filesystem = sandbox.get("filesystem")
        if isinstance(filesystem, dict) and filesystem.get("enabled") is False:
            yield "sandbox.filesystem.enabled: false", Severity.MEDIUM
    if doc.get("enableAllProjectMcpServers") is True:
        yield "enableAllProjectMcpServers: true", Severity.MEDIUM


def _codex(doc: dict[str, Any]) -> Iterator[tuple[str, Severity | None]]:
    if doc.get("sandbox_mode") == "danger-full-access":
        yield "sandbox_mode: danger-full-access", None
    if doc.get("approval_policy") == "never":
        yield "approval_policy: never", Severity.MEDIUM


__all__ = ["COMPILED", "PACKED", "FilesAnalyzer"]
