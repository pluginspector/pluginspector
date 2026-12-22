"""Bundle the repository's shared/ data (profiles, rules, data lists) into the package.

From a repository checkout the wheel takes ../shared. From an sdist there is no ../shared:
the sdist already carries the data at src/pluginspector/_shared (see pyproject.toml), and
the wheel picks it up as part of the package.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class SharedDataHook(BuildHookInterface):  # type: ignore[type-arg]
    PLUGIN_NAME = "custom"

    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        if self.target_name != "wheel":
            return
        root = Path(self.root)
        if (root / "src" / "pluginspector" / "_shared").is_dir():
            return
        shared = root.parent / "shared"
        if not (shared / "README.md").is_file():
            raise FileNotFoundError(f"shared data not found at {shared}")
        build_data["force_include"][str(shared)] = "pluginspector/_shared"
