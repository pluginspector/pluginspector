"""The Python package, the npm launcher and the changelog agree on the release version."""

import json
import re
from pathlib import Path

import pluginspector

REPO = Path(__file__).resolve().parents[2]


def test_versions_match() -> None:
    npm = json.loads((REPO / "ts" / "packages" / "npm-cli" / "package.json").read_text())
    assert npm["version"] == pluginspector.__version__
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    top = re.search(r"^## (\S+)", changelog, re.MULTILINE)
    assert top is not None
    assert top.group(1) == pluginspector.__version__
