"""The docs site: every page is in the navigation, and links that leave docs/ still work."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType
from typing import Any

import yaml

REPO = Path(__file__).resolve().parents[2]
DOCS = REPO / "docs"
BLOB = "https://github.com/pluginspector/pluginspector/blob/main/"
SKIP = ("superpowers/", "hooks/", "rules/", "clients/")


def _hook() -> ModuleType:
    spec = importlib.util.spec_from_file_location("repo_links", DOCS / "hooks" / "repo_links.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Loader(yaml.SafeLoader):
    """mkdocs.yml may use !!python/name tags (Material extensions): read them as strings."""


_Loader.add_multi_constructor("tag:yaml.org,2002:python/", lambda loader, suffix, node: suffix)


def _config() -> dict[str, Any]:
    doc = yaml.load((REPO / "mkdocs.yml").read_text(encoding="utf-8"), Loader=_Loader)  # noqa: S506
    assert isinstance(doc, dict)
    return doc


def _nav_files(nav: Any) -> list[str]:
    if isinstance(nav, str):
        return [nav]
    if isinstance(nav, list):
        return [f for item in nav for f in _nav_files(item)]
    if isinstance(nav, dict):
        return [f for value in nav.values() for f in _nav_files(value)]
    return []


def test_rewrite_links_leaving_docs() -> None:
    rewrite = _hook().rewrite
    assert rewrite("[c](../CHANGELOG.md)", "README.md") == f"[c]({BLOB}CHANGELOG.md)"
    assert rewrite("[r](rules/HK4.md)", "README.md") == "[r](rules/HK4.md)"
    assert rewrite("[x](../../RELEASING.md#setup)", "clients/claude.md") == (
        f"[x]({BLOB}RELEASING.md#setup)"
    )
    assert rewrite("[e](../examples/marketplace-intake/)", "ci.md") == (
        f"[e]({BLOB}examples/marketplace-intake/)"
    )
    assert rewrite("[w](https://example.invalid/a)", "ci.md") == "[w](https://example.invalid/a)"
    # Inside a code span or block, text is left alone.
    assert rewrite("`[c](../CHANGELOG.md)`", "README.md") == "`[c](../CHANGELOG.md)`"
    fence = "```\n[c](../CHANGELOG.md)\n```"
    assert rewrite(fence, "README.md") == fence


def test_nav_covers_every_page() -> None:
    nav = _nav_files(_config()["nav"])
    for f in nav:
        assert (DOCS / f).is_file(), f"nav entry {f} does not exist"
    pages = sorted(
        p.relative_to(DOCS).as_posix()
        for p in DOCS.rglob("*.md")
        if not p.relative_to(DOCS).as_posix().startswith(SKIP)
    )
    missing = [p for p in pages if p not in nav]
    assert not missing, f"pages missing from mkdocs.yml nav: {missing}"


def test_site_config_is_private_and_strict() -> None:
    cfg = _config()
    assert cfg["site_url"] == "https://pluginspector.github.io/pluginspector/"
    assert cfg["theme"]["name"] == "material"
    assert cfg["theme"]["font"] is False  # no Google Fonts requests
    assert "superpowers/" in cfg["exclude_docs"]


def test_pages_workflow_deploys_only_for_releases() -> None:
    doc = yaml.safe_load((REPO / ".github/workflows/pages.yml").read_text(encoding="utf-8"))
    triggers = doc.get("on", doc.get(True))
    # Not `push`: the github-pages environment refuses tags unless someone changes its settings.
    assert set(triggers) == {"workflow_run", "workflow_dispatch"}
    assert triggers["workflow_run"] == {"workflows": ["release"], "types": ["requested"]}
    checkout = doc["jobs"]["build"]["steps"][0]
    assert "github.event.workflow_run.head_branch" in checkout["with"]["ref"]
    release = yaml.safe_load((REPO / ".github/workflows/release.yml").read_text(encoding="utf-8"))
    assert release["name"] == "release"
    assert set(release.get("on", release.get(True))["push"]) == {"tags"}
