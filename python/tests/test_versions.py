"""Every package, pin and doc that names the release version agrees with the Python package."""

import json
import re
from pathlib import Path

import pytest

import pluginspector

REPO = Path(__file__).resolve().parents[2]
V = pluginspector.__version__
PACKAGES = ["npm-cli", "report-types", "action", "vscode"]
# Files that pin the version in prose or config: every x.y.z there must be the current one.
PINNED = [
    "README.md",
    "pyproject.toml",
    ".pre-commit-hooks.yaml",
    "ci/gitlab/pluginspector.gitlab-ci.yml",
    "docs/ci.md",
    "docs/getting-started.md",
    "docs/mcp.md",
    "plugin/README.md",
    "examples/marketplace-intake/workflow.yml",
    "examples/marketplace-intake/comment.yml",
    "shared/ci/plugin.yml",
    "ts/packages/action/README.md",
]
_SEMVER = re.compile(r"(?:pluginspector[@=:-]{1,2}|@v|rev: v|VERSION: \"|Status: )(\d+\.\d+\.\d+)")


def test_versions_match() -> None:
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    # Work since the last release sits above it, under "Unreleased".
    top = re.search(r"^## (?!Unreleased)(\S+)", changelog, re.MULTILINE)
    assert top is not None
    assert top.group(1) == V


def test_the_action_and_our_own_plugin_follow() -> None:
    main = (REPO / "ts/packages/action/src/main.ts").read_text(encoding="utf-8")
    assert f'actionVersion = "{V}"' in main  # else the Action keeps installing an old scanner
    for manifest in ("plugin.json", ".claude-plugin/plugin.json", "gemini-extension.json"):
        assert json.loads((REPO / "plugin" / manifest).read_text())["version"] == V


def test_the_mcp_registry_listing_follows() -> None:
    server = json.loads((REPO / "server.json").read_text(encoding="utf-8"))
    npm = json.loads((REPO / "ts/packages/npm-cli/package.json").read_text(encoding="utf-8"))
    [package] = server["packages"]
    assert server["version"] == package["version"] == V
    # The registry refuses a package that does not name the listing back.
    assert (package["identifier"], server["name"]) == (npm["name"], npm["mcpName"])
    assert len(server["description"]) <= 100


@pytest.mark.parametrize("name", PACKAGES)
def test_npm_package_versions(name: str) -> None:
    pkg = json.loads((REPO / "ts" / "packages" / name / "package.json").read_text())
    assert pkg["version"] == V


@pytest.mark.parametrize("rel", PINNED)
def test_pinned_versions(rel: str) -> None:
    found = _SEMVER.findall((REPO / rel).read_text(encoding="utf-8"))
    assert found, f"no version pin found in {rel}"
    assert set(found) == {V}, f"{rel} pins {sorted(set(found))}, expected {V}"


def test_action_default_version() -> None:
    src = (REPO / "ts" / "packages" / "action" / "src" / "main.ts").read_text()
    assert f'actionVersion = "{V}"' in src
