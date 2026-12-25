"""Exit codes: 0 pass, 1 gate failed, 2 scan or usage error."""

from __future__ import annotations

from dataclasses import dataclass

from pluginspector.models import PluginReport, Report, Severity, Verdict

EXIT_OK = 0
EXIT_GATE = 1
EXIT_ERROR = 2


@dataclass(frozen=True)
class Gates:
    fail_on: Severity | None = None
    fail_on_incomplete: bool = False
    min_coverage: float | None = None


def failure(pr: PluginReport, gates: Gates) -> str | None:
    """Why this plugin fails the check, or None. The verdict decides, so the two always agree."""
    if pr.risk_assessment.verdict is Verdict.DO_NOT_INSTALL:
        return Verdict.DO_NOT_INSTALL.value
    active = [f for f in pr.findings if not f.inert and f.baseline is None]
    worst = max((f.severity for f in active), key=lambda s: s.rank, default=None)
    if worst is Severity.CRITICAL:
        return "it has a critical finding"
    if gates.fail_on and worst and worst.rank >= gates.fail_on.rank:
        return f"it has a {worst.value} finding (--fail-on {gates.fail_on.value})"
    done = pr.analysis_completeness
    if gates.fail_on_incomplete and not done.complete:
        return "part of it could not be read (--fail-on-incomplete)"
    if gates.min_coverage is not None and done.coverage < gates.min_coverage:
        return f"only {done.coverage:.0%} was read (--min-coverage {gates.min_coverage:.0%})"
    return None


def exit_code(report: Report, gates: Gates) -> int:
    failed = any(failure(pr, gates) is not None for pr in report.plugins)
    return EXIT_GATE if failed else EXIT_OK
