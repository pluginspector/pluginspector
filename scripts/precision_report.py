"""Write per-rule hit statistics over a corpus of plugins to build/precision.json.

Usage (from python/):  uv run python ../scripts/precision_report.py [--root DIR] [--out FILE]

--root defaults to the fetched public corpus (python/tests/corpus/.cache, see `make corpus`);
each directory under it is scanned with auto-detected targets. For every rule that produced
a live (not inert) finding, the report gives:

  hits             live findings of the rule across the corpus
  plugins_hit      plugins with at least one live finding of the rule
  share_of_corpus  plugins_hit / plugins scanned
  verdict_impact   plugins whose verdict would improve if the rule were dropped

The corpus is unlabeled, so these numbers bound false positives from above; they are not a
precision measurement. A rule with a high share or a high verdict impact is the place to look.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pluginspector.ingest.errors import NoPluginFound
from pluginspector.models import PluginReport, Verdict
from pluginspector.scan import ScanOptions, scan_target
from pluginspector.scoring.score import score

REPO = Path(__file__).resolve().parent.parent
DEFAULT_ROOT = REPO / "python" / "tests" / "corpus" / ".cache"
DEFAULT_OUT = REPO / "build" / "precision.json"
NOTE = (
    "Upper bound on false positives, not precision: the corpus is unlabeled, so every live "
    "hit counts until someone triages it."
)
_RANK = {Verdict.SAFE: 0, Verdict.CAUTION: 1, Verdict.DO_NOT_INSTALL: 2}


def _verdict_without(pr: PluginReport, rule_id: str) -> Verdict:
    kept = [f for f in pr.findings if f.rule_id != rule_id]
    comps = {c.id: c for c in pr.plugin.components}
    return score(kept, comps, pr.analysis_completeness).verdict


def rule_stats(plugins: Sequence[PluginReport]) -> dict[str, Any]:
    """Per-rule counts over the live findings of `plugins` (see the module docstring)."""
    rules: dict[str, dict[str, Any]] = {}
    for pr in plugins:
        live = [f for f in pr.findings if not f.inert]
        for rule_id in sorted({f.rule_id for f in live}):
            row = rules.setdefault(
                rule_id, {"hits": 0, "plugins_hit": 0, "share_of_corpus": 0.0, "verdict_impact": 0}
            )
            row["hits"] += sum(1 for f in live if f.rule_id == rule_id)
            row["plugins_hit"] += 1
            before = _RANK[pr.risk_assessment.verdict]
            if _RANK[_verdict_without(pr, rule_id)] < before:
                row["verdict_impact"] += 1
    total = len(plugins)
    for row in rules.values():
        row["share_of_corpus"] = round(row["plugins_hit"] / total, 4) if total else 0.0
    ordered = dict(
        sorted(rules.items(), key=lambda kv: (-kv[1]["verdict_impact"], -kv[1]["plugins_hit"]))
    )
    return {"note": NOTE, "plugins": total, "rules": ordered}


def scan_root(root: Path) -> list[PluginReport]:
    out: list[PluginReport] = []
    for repo in sorted(p for p in root.iterdir() if p.is_dir()):
        try:
            out += scan_target(str(repo), ScanOptions(max_plugins=1000)).plugins
        except NoPluginFound:
            continue
    return out


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    ap.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args(argv)
    if not args.root.is_dir():
        print(f"no corpus at {args.root}: run `make corpus` first", file=sys.stderr)
        return 1
    stats = rule_stats(scan_root(args.root))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    print(f"{stats['plugins']} plugins, {len(stats['rules'])} rules hit -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
