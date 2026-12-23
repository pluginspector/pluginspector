"""Extract zip and tar archives safely: no links, no escapes, no bombs."""

from __future__ import annotations

import contextlib
import re
import shutil
import stat
import tarfile
import zipfile
import zlib
from pathlib import Path
from typing import IO, Literal

from pluginspector.ingest.errors import IngestError
from pluginspector.ingest.limits import IngestLimits
from pluginspector.models import CompletenessIssue

ARCHIVE_SUFFIXES = (".zip", ".vsix", ".tar", ".tar.gz", ".tgz")
_ZIP_SUFFIXES = (".zip", ".vsix")
_DRIVE = re.compile(r"^[A-Za-z]:")
_CHUNK = 64 * 1024


def is_archive(path: Path) -> bool:
    return path.name.lower().endswith(ARCHIVE_SUFFIXES)


def _safe_name(name: str) -> bool:
    if not name or name.startswith(("/", "\\")) or _DRIVE.match(name) or "\x00" in name:
        return False
    parts = re.split(r"[/\\]", name)
    return ".." not in parts


def _check_totals(archive: Path, count: int, total: int, limits: IngestLimits) -> None:
    if count > limits.max_files:
        raise IngestError(f"archive has too many members ({count} > {limits.max_files})")
    if total > limits.max_total_bytes:
        raise IngestError(f"archive uncompressed size {total} exceeds {limits.max_total_bytes}")
    size = max(archive.stat().st_size, 1)
    if total / size > limits.max_compression_ratio:
        raise IngestError(
            f"archive compression ratio {total / size:.0f} exceeds {limits.max_compression_ratio}"
        )


class _Budget:
    """Counts bytes actually written, in case headers understate sizes."""

    def __init__(self, limit: int) -> None:
        self.left = limit

    def copy(self, src: IO[bytes], dst: Path) -> None:
        dst.parent.mkdir(parents=True, exist_ok=True)
        with dst.open("wb") as out:
            while chunk := src.read(_CHUNK):
                self.left -= len(chunk)
                if self.left < 0:
                    raise IngestError(
                        "archive uncompressed size exceeds the limit while extracting"
                    )
                out.write(chunk)


# One member that cannot be read or written (corrupt data, a name the filesystem refuses) is
# skipped and recorded; the rest of the archive is still scanned.
# NotImplementedError: an unsupported compression method; RuntimeError: an encrypted member;
# UnicodeDecodeError: a local header name that is not the UTF-8 it claims to be.
_MEMBER_ERRORS = (
    OSError,
    EOFError,
    zipfile.BadZipFile,
    zlib.error,
    tarfile.TarError,
    NotImplementedError,
    RuntimeError,
    UnicodeDecodeError,
)


def _unreadable(name: str, target: Path, exc: BaseException) -> CompletenessIssue:
    with contextlib.suppress(OSError):
        target.unlink(missing_ok=True)
    return CompletenessIssue(reason="unreadable_member", path=name, detail=str(exc)[:200])


def _target(dest: Path, name: str) -> Path | None:
    target = (dest / name).resolve()
    root = dest.resolve()
    return target if target == root or root in target.parents else None


def extract_archive(archive: Path, dest: Path, limits: IngestLimits) -> list[CompletenessIssue]:
    dest.mkdir(parents=True, exist_ok=True)
    if archive.name.lower().endswith(_ZIP_SUFFIXES):
        return _extract_zip(archive, dest, limits)
    return _extract_tar(archive, dest, limits)


def _extract_zip(archive: Path, dest: Path, limits: IngestLimits) -> list[CompletenessIssue]:
    issues: list[CompletenessIssue] = []
    try:
        zf = zipfile.ZipFile(archive)
    except (zipfile.BadZipFile, OSError, UnicodeDecodeError, NotImplementedError) as exc:
        raise IngestError(f"not a valid zip archive: {exc}") from exc
    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        _check_totals(archive, len(infos), sum(i.file_size for i in infos), limits)
        budget = _Budget(limits.max_total_bytes)
        for info in infos:
            mode = info.external_attr >> 16
            target = _target(dest, info.filename) if _safe_name(info.filename) else None
            if target is None or stat.S_IFMT(mode) not in (0, stat.S_IFREG):
                issues.append(CompletenessIssue(reason="unsafe_member", path=info.filename))
                continue
            try:
                with zf.open(info) as src:
                    budget.copy(src, target)
            except _MEMBER_ERRORS as exc:
                issues.append(_unreadable(info.filename, target, exc))
    return issues


def _extract_tar(archive: Path, dest: Path, limits: IngestLimits) -> list[CompletenessIssue]:
    issues: list[CompletenessIssue] = []
    try:
        # Plain or gzip only: probing every compression ("r:*") lets a few bytes that read as
        # a legacy .lzma header demand a multi-GiB dictionary.
        with archive.open("rb") as fh:
            mode: Literal["r:gz", "r:"] = "r:gz" if fh.read(2) == b"\x1f\x8b" else "r:"
        tf = tarfile.open(archive, mode)  # noqa: S202, SIM115 - closed by the with below; members are vetted one by one below
    except (tarfile.TarError, OSError, EOFError, zlib.error) as exc:
        raise IngestError(f"not a valid tar archive: {exc}") from exc
    with tf:
        try:
            members = [m for m in tf.getmembers() if not m.isdir()]
        except (tarfile.TarError, EOFError, OSError, zlib.error) as exc:  # truncated or corrupt
            raise IngestError(f"not a valid tar archive: {exc}") from exc
        _check_totals(archive, len(members), sum(m.size for m in members if m.isreg()), limits)
        budget = _Budget(limits.max_total_bytes)
        for m in members:
            target = _target(dest, m.name) if _safe_name(m.name) else None
            if target is None or not m.isreg():
                issues.append(CompletenessIssue(reason="unsafe_member", path=m.name))
                continue
            try:
                checked = tarfile.data_filter(m, str(dest))
            except tarfile.FilterError:
                issues.append(CompletenessIssue(reason="unsafe_member", path=m.name))
                continue
            try:
                src = tf.extractfile(checked)
                if src is None:
                    issues.append(CompletenessIssue(reason="unsafe_member", path=m.name))
                    continue
                with src:
                    budget.copy(src, target)
            except _MEMBER_ERRORS as exc:
                issues.append(_unreadable(m.name, target, exc))
    return issues


def remove_tree(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)
