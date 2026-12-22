"""npm and PyPI packages as scan targets: fetch the archive, check its digest, unpack it.

Only ever called with ``--online``. Nothing from the package runs: the archive is read and
unpacked with the same limits as any other archive.
"""

from __future__ import annotations

import base64
import hashlib
import re
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

from pluginspector.deps import http as web
from pluginspector.ingest.archive import extract_archive
from pluginspector.ingest.errors import IngestError
from pluginspector.ingest.limits import IngestLimits
from pluginspector.models import CompletenessIssue, Provenance

_NPM_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$", re.I)
_PYPI_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+!_-]*$")


@dataclass(frozen=True)
class PackageRef:
    ecosystem: Literal["npm", "PyPI"]
    name: str
    version: str | None


def parse_package_spec(spec: str) -> PackageRef | None:
    """``npm:<name>[@<version>]`` or ``pypi:<name>[==<version>]``; None for anything else."""
    if spec.startswith("npm:"):
        rest = spec[4:]
        scope = "@" if rest.startswith("@") else ""
        name, _, version = rest.removeprefix("@").partition("@")
        name = scope + name
        if not _NPM_NAME.match(name) or (version and not _VERSION.match(version)):
            return None
        return PackageRef("npm", name, version or None)
    if spec.startswith("pypi:"):
        name, _, version = spec[5:].partition("==")
        if not _PYPI_NAME.match(name) or (version and not _VERSION.match(version)):
            return None
        return PackageRef("PyPI", name, version or None)
    return None


def _npm(ref: PackageRef, opener: web.Opener | None) -> tuple[str, str, str, str]:
    """(version, archive URL, archive suffix, expected digest) for an npm package."""
    meta = web.get_json(f"https://registry.npmjs.org/{quote(ref.name, safe='@')}", opener=opener)
    version = ref.version or _get(meta, "dist-tags", "latest")
    dist = _get(meta, "versions", str(version), "dist")
    if not isinstance(version, str) or not isinstance(dist, dict):
        raise IngestError(f"npm package {ref.name} has no version {ref.version or 'latest'}")
    url = dist.get("tarball")
    integrity = dist.get("integrity")
    shasum = dist.get("shasum")
    sri = next(
        (s for s in str(integrity or "").split() if s.startswith("sha512-")),
        None,
    )
    digest = sri or (f"sha1:{shasum}" if isinstance(shasum, str) else None)
    if not isinstance(url, str) or digest is None:
        raise IngestError(f"npm package {ref.name}@{version} has no tarball or checksum")
    return version, url, ".tgz", digest


def _pypi(ref: PackageRef, opener: web.Opener | None) -> tuple[str, str, str, str]:
    """(version, archive URL, archive suffix, expected digest) for a PyPI project."""
    path = f"{quote(ref.name)}/{quote(ref.version)}" if ref.version else quote(ref.name)
    meta = web.get_json(f"https://pypi.org/pypi/{path}/json", opener=opener)
    version = _get(meta, "info", "version")
    files = [u for u in (meta.get("urls") or []) if isinstance(u, dict)]
    sdists = [u for u in files if u.get("packagetype") == "sdist"]
    wheels = [u for u in files if str(u.get("filename", "")).endswith("py3-none-any.whl")]
    for f in sdists + wheels:
        name = str(f.get("filename", ""))
        sha = _get(f, "digests", "sha256")
        suffix = next((s for s in (".tar.gz", ".zip", ".tgz") if name.endswith(s)), None)
        if name.endswith(".whl"):
            suffix = ".zip"
        if suffix and isinstance(sha, str) and isinstance(f.get("url"), str):
            return str(version), f["url"], suffix, f"sha256:{sha}"
    raise IngestError(f"PyPI project {ref.name} has no source archive or pure-Python wheel")


def _get(doc: Any, *keys: str) -> Any:
    for k in keys:
        doc = doc.get(k) if isinstance(doc, dict) else None
    return doc


def _verify(data: bytes, digest: str, label: str) -> None:
    algo, _, want = digest.partition("-") if digest.startswith("sha512-") else digest.partition(":")
    if algo == "sha512":
        got = base64.b64encode(hashlib.sha512(data).digest()).decode()
    else:
        got = hashlib.new(algo, data).hexdigest()
        want = want.lower()
    if got != want:
        raise IngestError(f"integrity check failed for {label}: the download does not match {algo}")


def _single_root(folder: Path) -> Path:
    """The folder an archive wraps everything in (npm's ``package/``, an sdist's ``name-1.0/``)."""
    entries = list(folder.iterdir())
    if len(entries) == 1 and entries[0].is_dir() and not entries[0].is_symlink():
        return entries[0]
    return folder


def download_package(
    ref: PackageRef, folder: Path, limits: IngestLimits, opener: web.Opener | None = None
) -> tuple[Provenance, Path]:
    """Download ``ref`` into ``folder`` and check it against the registry's digest."""
    try:
        version, url, suffix, digest = (_npm if ref.ecosystem == "npm" else _pypi)(ref, opener)
        data = web.get_bytes(url, opener=opener, max_bytes=limits.max_total_bytes)
    except IngestError:
        raise
    except (OSError, ValueError) as exc:
        raise IngestError(f"could not fetch {ref.ecosystem} package {ref.name}: {exc}") from exc
    label = f"{ref.name}@{version}" if ref.ecosystem == "npm" else f"{ref.name}=={version}"
    _verify(data, digest, label)
    folder.mkdir(parents=True, exist_ok=True)
    archive = folder / f"package{suffix}"
    archive.write_bytes(data)
    source = f"npm:{label}" if ref.ecosystem == "npm" else f"pypi:{label}"
    prov = Provenance(source=source, kind="package", sha=digest, fetched_at=datetime.now(UTC))
    return prov, archive


def unpack(archive: Path, dest: Path, limits: IngestLimits) -> list[CompletenessIssue]:
    """Extract ``archive`` with the archive limits; its single wrapping folder becomes ``dest``."""
    raw = dest.parent / f".{dest.name}-raw"
    issues = extract_archive(archive, raw, limits)
    shutil.move(str(_single_root(raw)), dest)
    shutil.rmtree(raw, ignore_errors=True)
    return issues


def fetch_package(
    ref: PackageRef, dest: Path, limits: IngestLimits, opener: web.Opener | None = None
) -> tuple[Provenance, list[CompletenessIssue]]:
    """Download ``ref``, check its digest and unpack it at ``dest``."""
    work = dest.parent / f".{dest.name}-download"
    try:
        prov, archive = download_package(ref, work, limits, opener)
        return prov, unpack(archive, dest, limits)
    finally:
        shutil.rmtree(work, ignore_errors=True)
