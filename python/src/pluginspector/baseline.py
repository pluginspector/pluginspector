"""Baselines: findings a reviewer accepted, with a reason and an optional expiry.

A baseline is read only from the path the user passes (``--baseline``). A baseline file inside
a scanned plugin is plugin content, never configuration: otherwise a plugin could accept its
own findings.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ValidationError

from pluginspector.ingest.errors import IngestError
from pluginspector.models import BaselineNote, Finding, PluginReport, Report
from pluginspector.scoring.score import score

DEFAULT_FILE = ".pluginspector-baseline.yaml"


class BaselineError(IngestError):
    """The baseline file cannot be used (unreadable, bad YAML, wrong shape)."""


class BaselineEntry(BaseModel):
    plugin: str
    rule: str
    path: str | None = None
    fingerprint: str
    evidence_sha256: str | None = None
    reason: str
    expires: date | None = None


@dataclass
class Baseline:
    entries: list[BaselineEntry] = field(default_factory=list)


def _evidence_sha(f: Finding) -> str | None:
    return hashlib.sha256(f.evidence.encode("utf-8")).hexdigest() if f.evidence else None


def load_baseline(path: Path) -> Baseline:
    try:
        doc: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise BaselineError(f"cannot read baseline {path.name}: {exc}") from None
    except yaml.YAMLError as exc:
        raise BaselineError(f"baseline {path.name} is not valid YAML: {exc}") from None
    if (
        not isinstance(doc, dict)
        or doc.get("version") != 1
        or not isinstance(doc.get("entries"), list)
    ):
        raise BaselineError(f"baseline {path.name} must be a mapping with version: 1 and entries")
    try:
        return Baseline([BaselineEntry.model_validate(e) for e in doc["entries"]])
    except ValidationError as exc:
        raise BaselineError(
            f"baseline {path.name}: invalid entry ({exc.error_count()} errors)"
        ) from None


def write_baseline(report: Report, reason: str, expires: date | None) -> str:
    """YAML accepting every active finding in ``report``."""
    entries = [
        {
            "plugin": pr.plugin.name,
            "rule": f.rule_id,
            "path": f.location.path if f.location else None,
            "fingerprint": f.fingerprint,
            "evidence_sha256": _evidence_sha(f),
            "reason": reason,
            "expires": expires,
        }
        for pr in report.plugins
        for f in pr.findings
        if not f.inert and f.baseline is None
    ]
    header = "# PluginSpector baseline: findings accepted after review. Keep the reasons honest.\n"
    return header + yaml.safe_dump(
        {"version": 1, "entries": entries}, sort_keys=False, allow_unicode=True
    )


def _matches(e: BaselineEntry, f: Finding) -> bool:
    if e.rule != f.rule_id:
        return False
    if e.fingerprint == f.fingerprint:
        return True
    # Lines move when a file is edited: the same rule, file and evidence still match.
    path = f.location.path if f.location else None
    sha = _evidence_sha(f)
    return sha is not None and e.path == path and e.evidence_sha256 == sha


def _apply(pr: PluginReport, entries: list[BaselineEntry]) -> bool:
    changed = False
    for f in pr.findings:
        if f.baseline is not None:
            continue
        for e in entries:
            if _matches(e, f):
                f.baseline = BaselineNote(reason=e.reason, expires=e.expires)
                changed = True
                break
    return changed


def apply_baseline(report: Report, baseline: Baseline, today: date) -> Report:
    """Mark accepted findings (they then count for neither the score nor the gates)."""
    names = {pr.plugin.name for pr in report.plugins}
    live: dict[str, list[BaselineEntry]] = {}
    for e in baseline.entries:
        if e.plugin not in names:
            continue
        if e.expires is not None and e.expires < today:
            report.errors.append(
                f"baseline entry {e.rule} {e.path or '-'} expired on {e.expires.isoformat()}"
            )
            continue
        live.setdefault(e.plugin, []).append(e)
    for pr in report.plugins:
        if _apply(pr, live.get(pr.plugin.name, [])):
            components = {c.id: c for c in pr.plugin.components}
            pr.risk_assessment = score(pr.findings, components, pr.analysis_completeness)
    return report
