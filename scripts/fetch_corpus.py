"""Fetch the public plugin corpus into python/tests/corpus/.cache/ (git-ignored).

Usage (from python/):  uv run python ../scripts/fetch_corpus.py

Clones with PluginSpector's own safe clone (shallow, no submodules, no hooks, no
LFS), at pinned commits, so `pytest -m corpus` sees the same trees every time.
A repo already fetched at its pinned commit is skipped.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

from pluginspector.ingest.git import clone

REPO = Path(__file__).resolve().parent.parent
CACHE = REPO / "python" / "tests" / "corpus" / ".cache"
GEMINI_LIST = REPO / "shared" / "data" / "gemini_corpus.txt"

MARKETPLACES = [
    ("anthropics/claude-plugins-official", "c9308d8f85c0dd11919e9c9620743e5246980241"),
    ("openai/plugins", "84267b5457bcc380c35113b68caf6599099c31b5"),
    ("github/awesome-copilot", "162f673bfd07588d9b5ae48517b5327cbe93dc54"),
]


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
    if dest.is_dir() and marker.is_file() and marker.read_text().strip() == sha:
        return "cached"
    if dest.exists():
        shutil.rmtree(dest)
    prov = clone(f"https://github.com/{repo}.git", sha, dest)
    marker.write_text((prov.sha or sha) + "\n")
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
