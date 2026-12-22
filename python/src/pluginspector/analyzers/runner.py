"""Run analyzers; a failing analyzer makes the scan incomplete, never crashes it."""

from __future__ import annotations

from collections.abc import Sequence

from pluginspector.analyzers.base import Analyzer
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.models import CompletenessIssue, Finding, Plugin


def run_analyzers(
    plugin: Plugin, analyzers: Sequence[Analyzer], ctx: AnalysisContext
) -> tuple[list[Finding], list[CompletenessIssue]]:
    findings: list[Finding] = []
    issues: list[CompletenessIssue] = []
    failed: set[str] = set()
    # Enrich pre-pass: analyzers may add TextBlocks (hook output, tool descriptions) that
    # other analyzers, such as the prose rules, then read in their run().
    for analyzer in analyzers:
        enrich = getattr(analyzer, "enrich", None)
        if enrich is None:
            continue
        try:
            enrich(plugin, ctx)
        except Exception as exc:  # noqa: BLE001 - same contract as run()
            failed.add(analyzer.name)
            issues.append(
                CompletenessIssue(
                    reason="analyzer_error", analyzer=analyzer.name, detail=repr(exc)[:300]
                )
            )
    for analyzer in analyzers:
        if analyzer.name in failed:
            continue
        try:
            produced = list(analyzer.run(plugin, ctx))
        except Exception as exc:  # noqa: BLE001 - any analyzer bug must not stop the scan
            issues.append(
                CompletenessIssue(
                    reason="analyzer_error", analyzer=analyzer.name, detail=repr(exc)[:300]
                )
            )
            continue
        undeclared = False
        for f in produced:
            if f.rule_id in analyzer.rule_ids:
                findings.append(f)
            elif not undeclared:
                undeclared = True
                issues.append(
                    CompletenessIssue(
                        reason="undeclared_rule", analyzer=analyzer.name, detail=f.rule_id
                    )
                )
    return findings, issues
