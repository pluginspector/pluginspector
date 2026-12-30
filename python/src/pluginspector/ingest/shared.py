"""Plugins of one repository that share files: a link in a plugin to a folder beside it.

Clients copy the shared files in when they install such a plugin, so the scan does the same.
A link that leaves the repository stays a link, and MF2 reports it.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from pluginspector.ingest.limits import IngestLimits

MAX_LINK_DEPTH = 3


class _TooLarge(Exception):
    pass


def _inside(path: Path, folder: Path) -> bool:
    return path == folder or folder in path.parents


def _shares(root: Path, repo: Path) -> bool:
    """Whether a link in ``root`` leads out of it, to somewhere else in ``repo``."""
    for here, folders, files in os.walk(root):
        for name in (*folders, *files):
            path = Path(here, name)
            if path.is_symlink():
                target = Path(os.path.realpath(path))
                if not _inside(target, root) and _inside(target, repo):
                    return True
    return False


class _Copy:
    def __init__(self, root: Path, repo: Path, limits: IngestLimits) -> None:
        self.root, self.repo, self.limits = root, repo, limits
        self.files = self.size = 0

    def file(self, source: Path, dest: Path) -> None:
        self.files += 1
        self.size += source.stat().st_size
        if self.files > self.limits.max_files or self.size > self.limits.max_total_bytes:
            raise _TooLarge
        shutil.copy2(source, dest)

    def folder(self, source: Path, dest: Path, home: Path, depth: int) -> None:
        """Copy ``source``; ``home`` is the tree whose own links may stay links."""
        dest.mkdir(parents=True, exist_ok=True)
        for entry in os.scandir(source):
            path, to = Path(entry.path), dest / entry.name
            if entry.is_symlink():
                self.link(path, to, home, depth)
            elif entry.is_dir():
                if entry.name != ".git":
                    self.folder(path, to, home, depth)
            elif entry.is_file():
                self.file(path, to)

    def link(self, path: Path, to: Path, home: Path, depth: int) -> None:
        target = Path(os.path.realpath(path))
        if not target.exists() and _inside(target, self.repo):
            return  # nothing is there, so a client has nothing to load
        shared = (
            depth < MAX_LINK_DEPTH
            and _inside(target, self.repo)
            and not _inside(target, home)
            and not _inside(self.root, target)  # the plugin itself is in there: no end
        )
        if not shared:
            to.symlink_to(os.readlink(path))
        elif target.is_dir():
            self.folder(target, to, target, depth + 1)
        elif target.is_file():
            self.file(target, to)


def with_shared_files(root: Path, repo: Path, workdir: Path, limits: IngestLimits) -> Path:
    """``root`` itself, or a copy of it in ``workdir`` with the files that it shares."""
    root, repo = Path(os.path.realpath(root)), Path(os.path.realpath(repo))
    if root == repo or not _inside(root, repo) or not _shares(root, repo):
        return root
    dest = workdir / root.name
    try:
        _Copy(root, repo, limits).folder(root, dest, root, 0)
    except (_TooLarge, OSError):
        return root  # MF2 then says that the plugin points outside itself
    return dest
