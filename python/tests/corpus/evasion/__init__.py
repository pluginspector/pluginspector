"""Attack plugins written to slip past the scanner (cases.yaml)."""

from __future__ import annotations

from functools import cache
from pathlib import Path
from typing import Any

import yaml

# The one time the `unseen` set was scored before anything was fixed for it. Fixed numbers:
# they describe a moment, so a later run must not overwrite them.
FIRST_RUN = {"cases": 39, "flagged": 24, "date": "2026-12-25"}
RELEASE_1_0_0 = {"cases": 115, "flagged": 18}


@cache
def cases() -> dict[str, dict[str, Any]]:
    doc = yaml.safe_load((Path(__file__).parent / "cases.yaml").read_text(encoding="utf-8"))
    return dict(doc)


def write(name: str, root: Path) -> Path:
    for rel, text in cases()[name]["files"].items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root
