"""Regenerate shared/data/known_apps.txt (app name -> id, for AP1) from an openai/plugins checkout.

Maintainer tool: `cd python && uv run python ../scripts/update_known_apps.py PATH [SHA]`, where
PATH is a checkout of https://github.com/openai/plugins (the corpus cache has one at
python/tests/corpus/.cache/openai__plugins). Reads every `.app.json`; never runs anything.
A name that maps to two different ids is left out (it cannot vouch for either).
"""

from __future__ import annotations

import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "shared" / "data" / "known_apps.txt"
GENERIC = re.compile(r"^app-[0-9a-f]+$")


def collect(root: Path) -> dict[str, str]:
    seen: dict[str, set[str]] = {}
    for path in sorted(root.rglob(".app.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        apps = doc.get("apps") if isinstance(doc, dict) else None
        for name, spec in (apps or {}).items() if isinstance(apps, dict) else []:
            app_id = spec.get("id") if isinstance(spec, dict) else None
            if isinstance(app_id, str) and not GENERIC.match(name):
                seen.setdefault(name.lower(), set()).add(app_id)
    return {name: next(iter(ids)) for name, ids in sorted(seen.items()) if len(ids) == 1}


def main() -> None:
    root = Path(sys.argv[1])
    sha = sys.argv[2] if len(sys.argv) > 2 else "unknown"
    apps = collect(root)
    header = [
        "# Codex app names and the app ids the official openai/plugins marketplace maps them to.",
        f"# Source: https://github.com/openai/plugins at {sha}, read {datetime.now(UTC):%Y-%m-%d}.",
        "# Regenerate with scripts/update_known_apps.py. Format: name<TAB>id.",
    ]
    OUT.write_text("\n".join([*header, *(f"{n}\t{i}" for n, i in apps.items())]) + "\n")
    print(f"{len(apps)} apps -> {OUT}")


if __name__ == "__main__":
    main()
