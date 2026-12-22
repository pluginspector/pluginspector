"""A PyInstaller one-file build finds the shared data unpacked under sys._MEIPASS."""

import sys
from pathlib import Path

import pytest

from pluginspector import _paths


def test_frozen_shared_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bundled = tmp_path / "pluginspector" / "_shared"
    bundled.mkdir(parents=True)
    (bundled / "README.md").write_text("shared data\n")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    _paths.shared_dir.cache_clear()
    try:
        assert _paths.shared_dir() == bundled
    finally:
        _paths.shared_dir.cache_clear()


def test_unfrozen_shared_dir_is_the_repo_copy() -> None:
    _paths.shared_dir.cache_clear()
    assert (_paths.shared_dir() / "rules" / "catalog.yaml").is_file()
