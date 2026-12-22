import hashlib
import os
import sys
from pathlib import Path

import pytest

from pluginspector.ingest.limits import IngestLimits
from pluginspector.ingest.local import walk_tree

needs_symlinks = pytest.mark.skipif(sys.platform == "win32", reason="symlinks")


def test_relative_posix_paths_and_hash(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "b.txt").write_bytes(b"hi")
    [f] = walk_tree(tmp_path).files
    assert (f.path, f.size, f.sha256) == ("a/b.txt", 2, hashlib.sha256(b"hi").hexdigest())


@needs_symlinks
def test_symlink_outside_root_not_followed(tmp_path: Path) -> None:
    os.symlink("/etc", tmp_path / "etc-link")
    files = walk_tree(tmp_path).files
    assert [(f.path, f.is_symlink, f.target_outside_root) for f in files] == [
        ("etc-link", True, True)
    ]


@needs_symlinks
def test_symlink_loop_terminates(tmp_path: Path) -> None:
    (tmp_path / "d").mkdir()
    os.symlink("..", tmp_path / "d" / "up")
    paths = [f.path for f in walk_tree(tmp_path).files]
    assert paths == ["d/up"]


def test_file_over_cap_skipped(tmp_path: Path) -> None:
    (tmp_path / "big").write_bytes(b"x" * 11)
    r = walk_tree(tmp_path, IngestLimits(max_file_bytes=10))
    assert r.files[0].skipped_reason == "file_too_large"
    assert [i.reason for i in r.issues] == ["file_too_large"]


def test_file_count_cap(tmp_path: Path) -> None:
    for i in range(5):
        (tmp_path / f"f{i}").write_text("x")
    r = walk_tree(tmp_path, IngestLimits(max_files=3))
    assert len(r.files) == 3
    assert [i.reason for i in r.issues] == ["file_count_limit"]


def test_binary_detection_and_exclude(tmp_path: Path) -> None:
    (tmp_path / "bin").write_bytes(b"\x00abc")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("1")
    r = walk_tree(tmp_path, exclude=["node_modules/**"])
    assert [(f.path, f.is_binary) for f in r.files] == [("bin", True)]


@pytest.mark.skipif(sys.platform == "win32", reason="filename chars")
def test_hostile_filename_recorded_verbatim(tmp_path: Path) -> None:
    (tmp_path / "evil\x1b[31m.md").write_text("x")
    assert walk_tree(tmp_path).files[0].path == "evil\x1b[31m.md"
