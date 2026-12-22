"""Regenerate shared/data/top_npm.txt and top_pypi.txt (the names SU2 protects).

Maintainer tool, needs network: `cd python && uv run python ../scripts/update_top_packages.py`.
Source: packages.ecosyste.ms, packages sorted by downloads. Sends no data but the query.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "shared" / "data"
API = "https://packages.ecosyste.ms/api/v1/registries/{registry}/packages"
LISTS = {"top_npm.txt": "npmjs.org", "top_pypi.txt": "pypi.org"}
COUNT = 5000
PER_PAGE = 1000


def fetch(registry: str) -> list[str]:
    names: list[str] = []
    page = 1
    while len(names) < COUNT:
        url = f"{API.format(registry=registry)}?sort=downloads&order=desc&per_page={PER_PAGE}&page={page}"
        req = urllib.request.Request(url, headers={"User-Agent": "pluginspector-data-script"})
        with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 - fixed https URL
            batch = json.load(resp)
        if not batch:
            break
        names += [p["name"] for p in batch if isinstance(p.get("name"), str)]
        page += 1
        time.sleep(1)
    unique = list(dict.fromkeys(n.strip() for n in names if n.strip()))
    return unique[:COUNT]


def main() -> int:
    today = datetime.now(UTC).date().isoformat()
    for filename, registry in LISTS.items():
        names = fetch(registry)
        header = (
            f"# Most downloaded {registry} packages (top {len(names)}), from packages.ecosyste.ms "
            f"on {today}.\n# SU2 flags dependency names that look like one of these. "
            "Regenerate with scripts/update_top_packages.py.\n"
        )
        (DATA / filename).write_text(header + "\n".join(names) + "\n", encoding="utf-8")
        print(f"{filename}: {len(names)} names")
    return 0


if __name__ == "__main__":
    sys.exit(main())
