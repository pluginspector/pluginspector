"""Walk a local tree within limits. Never follows symlinks."""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from pluginspector.ingest.limits import IngestLimits
from pluginspector.models import CompletenessIssue, FileEntry
from pluginspector.reach.globmatch import glob_match

_SNIFF_BYTES = 8192


@dataclass
class WalkResult:
    files: list[FileEntry] = field(default_factory=list)
    issues: list[CompletenessIssue] = field(default_factory=list)


def _excluded(rel: str, exclude: Sequence[str], is_dir: bool) -> bool:
    for pattern in exclude:
        if glob_match(pattern, rel):
            return True
        if is_dir and pattern.endswith("/**") and glob_match(pattern[:-3], rel):
            return True
    return False


def _inside(root_real: str, target_real: str) -> bool:
    return target_real == root_real or target_real.startswith(root_real.rstrip(os.sep) + os.sep)


def walk_tree(
    root: Path, limits: IngestLimits = IngestLimits(), exclude: Sequence[str] = ()
) -> WalkResult:
    result = WalkResult()
    seen_reasons: set[str] = set()
    root_real = os.path.realpath(root)
    total = 0

    def issue(reason: str, path: str) -> None:
        if reason not in seen_reasons:
            seen_reasons.add(reason)
            result.issues.append(CompletenessIssue(reason=reason, path=path))

    stack: list[tuple[str, str, int]] = [(str(root), "", 0)]
    stopped = False
    while stack and not stopped:
        dir_path, dir_rel, depth = stack.pop()
        try:
            with os.scandir(dir_path) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            result.issues.append(
                CompletenessIssue(reason="unreadable", path=dir_rel or ".", detail=str(exc))
            )
            continue
        subdirs: list[tuple[str, str, int]] = []
        for entry in entries:
            rel = f"{dir_rel}/{entry.name}" if dir_rel else entry.name
            if entry.is_dir(follow_symlinks=False):
                if entry.name == ".git" or _excluded(rel, exclude, is_dir=True):
                    continue
                if depth + 1 > limits.max_depth:
                    issue("depth_limit", rel)
                    continue
                subdirs.append((entry.path, rel, depth + 1))
                continue
            if _excluded(rel, exclude, is_dir=False):
                continue
            if len(result.files) >= limits.max_files:
                issue("file_count_limit", rel)
                stopped = True
                break
            result.files.append(_entry(entry, rel, root_real, limits, total, issue))
            total += result.files[-1].size if result.files[-1].sha256 else 0
        stack.extend(reversed(subdirs))
    result.files.sort(key=lambda f: f.path)
    return result


def _entry(
    entry: os.DirEntry[str],
    rel: str,
    root_real: str,
    limits: IngestLimits,
    total: int,
    record: Callable[[str, str], None],
) -> FileEntry:
    if entry.is_symlink():
        target = os.readlink(entry.path)
        resolved = os.path.realpath(entry.path)
        return FileEntry(
            path=rel,
            size=0,
            sha256=None,
            is_binary=False,
            is_symlink=True,
            symlink_target=target,
            target_outside_root=not _inside(root_real, resolved),
        )
    st = entry.stat(follow_symlinks=False)
    if not stat.S_ISREG(st.st_mode):
        return FileEntry(
            path=rel, size=0, sha256=None, is_binary=False, skipped_reason="special_file"
        )
    size = st.st_size
    if size > limits.max_file_bytes:
        record("file_too_large", rel)
        return FileEntry(
            path=rel,
            size=size,
            sha256=None,
            is_binary=_sniff_binary(entry.path),
            skipped_reason="file_too_large",
        )
    if total + size > limits.max_total_bytes:
        record("total_size_limit", rel)
        return FileEntry(
            path=rel, size=size, sha256=None, is_binary=False, skipped_reason="total_size_limit"
        )
    data = Path(entry.path).read_bytes()
    return FileEntry(
        path=rel,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        is_binary=b"\x00" in data[:_SNIFF_BYTES],
    )


def _sniff_binary(path: str) -> bool:
    with open(path, "rb") as fh:
        return b"\x00" in fh.read(_SNIFF_BYTES)
