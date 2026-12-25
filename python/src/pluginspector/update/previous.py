"""Load the approved version of a plugin and add the update-risk findings to a new scan."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import ValidationError

from pluginspector.ingest.errors import IngestError
from pluginspector.models import PluginReport, Report
from pluginspector.rules.registry import Rule
from pluginspector.scoring.score import score
from pluginspector.update.compare import compare

if TYPE_CHECKING:
    from pluginspector.engine import ScanOptions

REPORT_SCHEMA = "pluginspector-report/1"


def _json_report(path: Path) -> Report | None:
    """The report in ``path``, or None when the file is not JSON at all."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get("schema") != REPORT_SCHEMA:
        raise IngestError(f"{path.name} is JSON but not a {REPORT_SCHEMA} report")
    try:
        return Report.model_validate(doc)
    except ValidationError as exc:
        raise IngestError(
            f"{path.name}: invalid {REPORT_SCHEMA} report ({exc.error_count()} errors)"
        ) from None


def load_previous(spec: str, options: ScanOptions) -> Report:
    """A stored JSON report, or a scan of any target with the same platforms and no LLM."""
    path = Path(spec)
    if path.is_file() and path.suffix.lower() == ".json":
        report = _json_report(path)
        if report is not None:
            return report
    from pluginspector.engine import scan_target
    from pluginspector.ingest.errors import NoPluginFound

    # The approved version is usually one plugin, even when the new scan is recursive: try
    # it as one plugin first.
    plain = dataclasses.replace(options, previous=None, baseline=None, llm=None, recursive=False)
    try:
        return scan_target(spec, plain)
    except NoPluginFound:
        if not options.recursive:
            raise
    return scan_target(spec, dataclasses.replace(plain, recursive=True))


def pair(
    old: Report, new: Report
) -> tuple[list[tuple[PluginReport, PluginReport]], list[PluginReport]]:
    """(pairs, unpaired new plugins): by name; one plugin on each side always pairs."""
    if len(old.plugins) == 1 and len(new.plugins) == 1:
        return [(old.plugins[0], new.plugins[0])], []
    by_name = {p.plugin.name: p for p in old.plugins}
    pairs, unpaired = [], []
    for p in new.plugins:
        match = by_name.get(p.plugin.name)
        if match is None:
            unpaired.append(p)
        else:
            pairs.append((match, p))
    return pairs, unpaired


def _files(pr: PluginReport) -> list[tuple[str, str]]:
    return sorted((f.path, f.sha256 or "") for f in pr.plugin.files)


def _rescore(pr: PluginReport) -> None:
    components = {c.id: c for c in pr.plugin.components}
    fresh = score(pr.findings, components, pr.analysis_completeness)
    # Update findings only add risk; keep whichever assessment is higher (an LLM floor
    # applied earlier stays in place).
    if fresh.score > pr.risk_assessment.score:
        pr.risk_assessment = fresh


def apply_previous(report: Report, previous: Report, rules: dict[str, Rule]) -> Report:
    """``report`` with UP1–UP5 / CX5 findings against ``previous`` added, re-scored."""
    pairs, unpaired = pair(previous, report)
    for new in unpaired:
        new.change = "new"
    for old, new in pairs:
        new.change = "unchanged" if _files(old) == _files(new) else "changed"
        added = compare(old, new, rules)
        if added:
            new.findings = [*new.findings, *added]
            _rescore(new)
    return report


def diff_reports(previous: Report, report: Report, rules: dict[str, Rule]) -> Report:
    """Only the update-risk findings, scored on their own (``pluginspector diff``)."""
    pairs, unpaired = pair(previous, report)
    plugins = []
    for old, new in pairs:
        findings = compare(old, new, rules)
        components = {c.id: c for c in new.plugin.components}
        risk = score(findings, components, new.analysis_completeness)
        plugins.append(
            new.model_copy(update={"findings": findings, "risk_assessment": risk, "llm": None})
        )
    errors = [
        *report.errors,
        *(f"{p.plugin.name}: no matching plugin in the previous scan" for p in unpaired),
    ]
    return report.model_copy(update={"plugins": plugins, "errors": errors})
