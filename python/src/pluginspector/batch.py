"""``pluginspector batch``: scan a list of targets, one JSON report each, resumable.

Each report is written to a hidden temporary file and renamed into place, so a report file
that exists is complete; a rerun skips targets whose report parses and scans the rest.
"""

from __future__ import annotations

import dataclasses
import json
import multiprocessing
import os
import re
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from pluginspector.engine import ScanOptions, scan_target
from pluginspector.exit import EXIT_ERROR, Gates, exit_code
from pluginspector.ingest.errors import IngestError
from pluginspector.models import Report
from pluginspector.report.json_report import to_json
from pluginspector.report.sanitize import clean

BATCH_SCHEMA = "pluginspector-batch/1"
_SLUG = re.compile(r"[^A-Za-z0-9._-]")


@dataclass(frozen=True)
class Target:
    line: int
    spec: str

    @property
    def stem(self) -> str:
        return f"{self.line:04d}-{_SLUG.sub('_', self.spec)[:60]}"


@dataclass
class Outcome:
    target: Target
    report: Report | None = None
    error: str | None = None
    resumed: bool = False


def read_targets(path: Path) -> list[Target]:
    """One target per line; blank lines and lines starting with ``#`` are skipped."""
    out = []
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if line and not line.startswith("#"):
            out.append(Target(n, line))
    return out


def _write(dest: Path, text: str) -> None:
    tmp = dest.with_name(f".{dest.name}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, dest)


def _existing(path: Path) -> Report | None:
    try:
        return Report.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, ValidationError):
        return None


def _scan_one(spec: str, options: ScanOptions) -> tuple[str | None, str | None]:
    """(report JSON, error); runs in a worker process with --jobs > 1."""
    try:
        return to_json(scan_target(spec, options)), None
    except IngestError as exc:
        return None, str(exc)


def run_batch(
    list_file: Path, out_dir: Path, options: ScanOptions, gates: Gates, jobs: int
) -> tuple[int, int, int]:
    """Scan every target not already done. Returns (exit code, scanned, resumed)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    targets = read_targets(list_file)
    per_target = dataclasses.replace(options, jobs=1)
    outcomes: dict[int, Outcome] = {}
    todo: list[Target] = []
    for t in targets:
        done = _existing(out_dir / f"{t.stem}.json")
        if done is not None:
            outcomes[t.line] = Outcome(t, report=done, resumed=True)
        else:
            todo.append(t)

    def record(t: Target, text: str | None, error: str | None) -> None:
        err_file = out_dir / f"{t.stem}.error.txt"
        if text is not None:
            _write(out_dir / f"{t.stem}.json", text)
            err_file.unlink(missing_ok=True)
            outcomes[t.line] = Outcome(t, report=Report.model_validate_json(text))
        else:
            _write(err_file, f"{error}\n")
            outcomes[t.line] = Outcome(t, error=error)

    if jobs > 1 and len(todo) > 1 and options.llm is None:
        ctx = multiprocessing.get_context("spawn")
        with ProcessPoolExecutor(max_workers=min(jobs, len(todo)), mp_context=ctx) as pool:
            futures = [(t, pool.submit(_scan_one, t.spec, per_target)) for t in todo]
            for t, fut in futures:
                record(t, *fut.result())
    else:
        for t in todo:
            record(t, *_scan_one(t.spec, per_target))

    entries = []
    worst = 0
    for t in targets:
        o = outcomes[t.line]
        code = exit_code(o.report, gates) if o.report is not None else EXIT_ERROR
        worst = max(worst, code)
        entries.append(
            {
                "target": t.spec,
                "report": f"{t.stem}.json" if o.report is not None else None,
                "error": clean(o.error) if o.error else None,
                "exit_code": code,
                "verdicts": [
                    pr.risk_assessment.verdict.value
                    for pr in (o.report.plugins if o.report else [])
                ],
            }
        )
    _write(
        out_dir / "summary.json",
        json.dumps({"schema": BATCH_SCHEMA, "targets": entries}, indent=2) + "\n",
    )
    resumed = sum(1 for o in outcomes.values() if o.resumed)
    return worst, len(todo), resumed
