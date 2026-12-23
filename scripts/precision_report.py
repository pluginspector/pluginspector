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

With --llm-provider NAME [--llm-model M] [--limit N] it instead runs the LLM review over the
first N corpus directories that hold a plugin whose static verdict is not SAFE, and writes
build/precision-llm.json:

  static_dni  plugins whose static verdict was DO NOT INSTALL
  llm_dni     of those plugins, how many are still DO NOT INSTALL after the review
  per_rule    per rule, findings the model confirmed and disputed

This sends plugin text to the chosen provider (see docs/llm.md).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pluginspector.ingest.errors import NoPluginFound
from pluginspector.llm.config import LlmOptions, options_from_cli
from pluginspector.llm.stage import CONFIRMED_TAG, UNCONFIRMED_TAG
from pluginspector.models import PluginReport, Verdict
from pluginspector.engine import ScanOptions, scan_target
from pluginspector.scoring.score import score

REPO = Path(__file__).resolve().parent.parent
DEFAULT_ROOT = REPO / "python" / "tests" / "corpus" / ".cache"
DEFAULT_OUT = REPO / "build" / "precision.json"
DEFAULT_LLM_OUT = REPO / "build" / "precision-llm.json"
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


def llm_stats(plugins: Sequence[PluginReport]) -> dict[str, Any]:
    """Static against reviewed verdicts over LLM-reviewed `plugins` (see the module docstring)."""
    reviewed = [pr for pr in plugins if pr.llm is not None]
    static_dni = [
        pr for pr in reviewed if pr.llm and pr.llm.static_verdict == Verdict.DO_NOT_INSTALL
    ]
    per_rule: dict[str, dict[str, int]] = {}
    for pr in reviewed:
        for f in pr.findings:
            for tag, key in ((CONFIRMED_TAG, "confirmed"), (UNCONFIRMED_TAG, "disputed")):
                if tag in f.tags:
                    row = per_rule.setdefault(f.rule_id, {"confirmed": 0, "disputed": 0})
                    row[key] += 1
    return {
        "plugins": len(reviewed),
        "static_dni": len(static_dni),
        "llm_dni": sum(
            1 for pr in static_dni if pr.risk_assessment.verdict == Verdict.DO_NOT_INSTALL
        ),
        "per_rule": dict(sorted(per_rule.items())),
        "issues": sorted({i.reason for pr in reviewed if pr.llm for i in pr.llm.issues}),
    }


def _repos(root: Path) -> list[Path]:
    return sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith((".", "_")))


def _scan(repo: Path, options: ScanOptions) -> list[PluginReport]:
    try:
        return scan_target(str(repo), options).plugins
    except NoPluginFound:
        return []


def scan_root(root: Path) -> list[PluginReport]:
    return [pr for repo in _repos(root) for pr in _scan(repo, ScanOptions(max_plugins=1000))]


def review_root(root: Path, llm: LlmOptions, limit: int) -> list[PluginReport]:
    """The LLM review of the first `limit` directories under `root` with a non-SAFE plugin."""
    out: list[PluginReport] = []
    picked = 0
    for repo in _repos(root):
        if picked >= limit:
            break
        static = _scan(repo, ScanOptions(max_plugins=1000))
        if all(pr.risk_assessment.verdict == Verdict.SAFE for pr in static):
            continue
        picked += 1
        out += _scan(repo, ScanOptions(max_plugins=1000, llm=llm))
    return out


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    ap.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--llm-provider")
    ap.add_argument("--llm-model")
    ap.add_argument("--limit", type=int, default=10)
    args = ap.parse_args(argv)
    if not args.root.is_dir():
        print(f"no corpus at {args.root}: run `make corpus` first", file=sys.stderr)
        return 1
    if args.llm_provider:
        llm = options_from_cli(args.llm_provider, args.llm_model, None, "en", None, None)
        out = args.out or DEFAULT_LLM_OUT
        stats = llm_stats(review_root(args.root, llm, args.limit))
        summary = (
            f"{stats['plugins']} plugins reviewed, "
            f"DO NOT INSTALL {stats['static_dni']} -> {stats['llm_dni']}"
        )
    else:
        out = args.out or DEFAULT_OUT
        stats = rule_stats(scan_root(args.root))
        summary = f"{stats['plugins']} plugins, {len(stats['rules'])} rules hit"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    print(f"{summary} -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
