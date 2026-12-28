"""Fetch the public plugin corpus into python/tests/corpus/.cache/ (git-ignored).

Usage (from python/):  uv run python ../scripts/fetch_corpus.py

Clones with PluginSpector's own safe clone (shallow, no submodules, no hooks, no
LFS), at pinned commits, so `pytest -m corpus` sees the same trees every time.
A repo already fetched at its pinned commit is skipped.

github/awesome-copilot keeps each plugin's agents, skills, hooks and extensions apart from
its manifest and puts them together when it serves the plugin. The corpus holds that served
form: the manifests alone would say nothing about what people install.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

from pluginspector.ingest.git import clone

REPO = Path(__file__).resolve().parent.parent
CACHE = REPO / "python" / "tests" / "corpus" / ".cache"
GEMINI_LIST = REPO / "shared" / "data" / "gemini_corpus.txt"

MARKETPLACES = [
    ("anthropics/claude-plugins-official", "c9308d8f85c0dd11919e9c9620743e5246980241"),
    ("openai/plugins", "84267b5457bcc380c35113b68caf6599099c31b5"),
    ("github/awesome-copilot", "162f673bfd07588d9b5ae48517b5327cbe93dc54"),
]


ASSEMBLED = "github/awesome-copilot"
_CATALOG = "com.github.awesome-copilot"  # its own part of a manifest: what to copy in
_COPILOT = "com.github.copilot"
_SERVED_FIELDS = (
    "name", "version", "description", "author", "homepage", "repository", "license", "keywords",
)  # fmt: skip
_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"


def _copy(src: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if src.is_dir():
        shutil.copytree(src, dest, dirs_exist_ok=True, symlinks=True)
    else:
        shutil.copy(src, dest)


def assemble(repo: Path) -> int:
    """Turn every ``plugins/<name>`` into what the repository serves; return how many.

    Follows its .github/scripts/catalog/materialize-plugins.mjs. Fails on a missing part, so
    a half-built plugin is never measured.
    """
    done = 0
    for manifest in sorted((repo / "plugins").glob("*/plugin.json")):
        plugin = manifest.parent
        raw: dict[str, Any] = json.loads(manifest.read_text(encoding="utf-8"))
        vendor = raw.get("extensions") or {}
        parts = vendor.get(_CATALOG) or {}
        for rel in parts.get("skills") or []:
            path = rel.removeprefix("./").rstrip("/")
            _copy(repo / path, plugin / path)
        for rel in parts.get("agents") or []:
            path = rel.removeprefix("./")
            _copy(repo / "agents" / f"{Path(path).stem}.agent.md", plugin / _COPILOT / path)
        for rel in parts.get("hooks") or []:
            path = rel.removeprefix("./").rstrip("/")
            _copy(repo / path, plugin / _COPILOT / path)
        names = {e.removeprefix("./extensions/").rstrip("/") for e in parts.get("extensions") or []}
        if (repo / "extensions" / raw["name"] / "extension.mjs").is_file():
            names.add(raw["name"])
        for name in sorted(names):
            _copy(repo / "extensions" / name, plugin / _COPILOT / "extensions" / name)
        served = {"$schema": _SCHEMA, **{k: raw[k] for k in _SERVED_FIELDS if k in raw}}
        if vendor.get(_COPILOT):
            served["extensions"] = {_COPILOT: vendor[_COPILOT]}
        manifest.write_text(json.dumps(served, indent=2) + "\n", encoding="utf-8")
        done += 1
    return done


def gemini_repos(path: Path = GEMINI_LIST) -> list[tuple[str, str]]:
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            repo, sha = line.split()
            out.append((repo, sha))
    return out


def fetch(repo: str, sha: str) -> str:
    dest = CACHE / repo.replace("/", "__")
    marker = dest.with_name(dest.name + ".sha")
    wanted = f"{sha} assembled" if repo == ASSEMBLED else sha
    if dest.is_dir() and marker.is_file() and marker.read_text().strip() == wanted:
        return "cached"
    if dest.exists():
        shutil.rmtree(dest)
    clone(f"https://github.com/{repo}.git", sha, dest)
    if repo == ASSEMBLED:
        assemble(dest)
    marker.write_text(wanted + "\n")
    return "fetched"


def main() -> int:
    CACHE.mkdir(parents=True, exist_ok=True)
    failed = 0
    for repo, sha in MARKETPLACES + gemini_repos():
        try:
            print(f"{fetch(repo, sha):8} {repo}@{sha[:12]}")
        except Exception as exc:  # noqa: BLE001 - report every repo, then fail
            failed += 1
            print(f"FAILED   {repo}: {exc}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
