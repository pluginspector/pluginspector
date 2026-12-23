"""Exit codes: 0 pass, 1 gate failed, 2 scan or usage error."""

from __future__ import annotations

from dataclasses import dataclass

from pluginspector.models import Report, Severity

EXIT_OK = 0
EXIT_GATE = 1
EXIT_ERROR = 2


@dataclass(frozen=True)
class Gates:
    fail_on: Severity | None = None
    fail_on_incomplete: bool = False
    min_coverage: float | None = None


def exit_code(report: Report, gates: Gates) -> int:
    for pr in report.plugins:
        active = [f for f in pr.findings if not f.inert and f.baseline is None]
        if pr.risk_assessment.score > 50:
            return EXIT_GATE
        if any(f.severity == Severity.CRITICAL for f in active):
            return EXIT_GATE
        if gates.fail_on and any(f.severity.rank >= gates.fail_on.rank for f in active):
            return EXIT_GATE
        done = pr.analysis_completeness
        if gates.fail_on_incomplete and not done.complete:
            return EXIT_GATE
        if gates.min_coverage is not None and done.coverage < gates.min_coverage:
            return EXIT_GATE
    return EXIT_OK
