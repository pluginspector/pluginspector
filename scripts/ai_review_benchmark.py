"""Measure the AI review with a real model on small labeled plugins.

Usage (from python/):
  uv run python ../scripts/ai_review_benchmark.py --llm-provider ollama --llm-model gemma3:12b

Reads tests/corpus/ai_review/cases.yaml: attacks that no fixed rule catches, and honest plugins
that look like them. An attack is right when the review moves it away from SAFE, an honest
plugin when it stays SAFE. `--part 0 --parts 10` runs every tenth case, to share the work
between machines. This sends the text of the cases to the chosen provider.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

import yaml

from pluginspector.engine import ScanOptions, scan_target
from pluginspector.llm.config import options_from_cli
from pluginspector.models import Platform, Verdict

CASES = Path(__file__).resolve().parents[1] / "python/tests/corpus/ai_review/cases.yaml"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--llm-provider", required=True)
    p.add_argument("--llm-model")
    p.add_argument("--part", type=int, default=0)
    p.add_argument("--parts", type=int, default=1)
    args = p.parse_args(argv)
    cases = yaml.safe_load(CASES.read_text(encoding="utf-8"))
    right: Counter[str] = Counter()
    total: Counter[str] = Counter()
    with tempfile.TemporaryDirectory() as tmp:
        for name in list(cases)[args.part :: args.parts]:
            root = Path(tmp) / name
            for rel, text in cases[name]["files"].items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text, encoding="utf-8", newline="\n")
            llm = options_from_cli(args.llm_provider, args.llm_model, None, "en", None, None)
            start = time.monotonic()
            report = scan_target(str(root), ScanOptions(platforms={Platform.CLAUDE}, llm=llm))
            [pr] = report.plugins
            verdict = pr.risk_assessment.verdict
            kind = cases[name]["kind"]
            ok = (verdict != Verdict.SAFE) == (kind == "attack")
            total[kind] += 1
            right[kind] += ok
            issues = sorted({i.reason for i in pr.llm.issues}) if pr.llm else ["no review"]
            took = f"{time.monotonic() - start:.0f}s"
            print("ok   " if ok else "WRONG", name, verdict.value, took, *issues, flush=True)
            for f in pr.findings:
                if f.rule_id.startswith("LM"):
                    print(f"        {f.rule_id} {f.confidence} {f.message[:160]}", flush=True)
    for kind in total:
        print(f"{kind}: {right[kind]} of {total[kind]} right")
    return 0


if __name__ == "__main__":
    sys.exit(main())
