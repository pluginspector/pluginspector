"""Locate the shared data directory (profiles, rules, schema)."""

from __future__ import annotations

import sys
from functools import cache
from pathlib import Path


@cache
def shared_dir() -> Path:
    """Return the bundled, then the installed ``_shared`` data dir, else the repo's ``shared/``."""
    meipass = getattr(sys, "_MEIPASS", None)
    if getattr(sys, "frozen", False) and meipass:
        # PyInstaller one-file build: data is unpacked under sys._MEIPASS (see pluginspector.spec).
        bundled = Path(meipass) / "pluginspector" / "_shared"
        if bundled.is_dir():
            return bundled
    here = Path(__file__).resolve().parent
    installed = here / "_shared"
    if installed.is_dir():
        return installed
    for parent in here.parents:
        candidate = parent / "shared"
        if (candidate / "README.md").is_file():
            return candidate
    raise FileNotFoundError("PluginSpector shared data directory not found")
