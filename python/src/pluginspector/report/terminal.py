"""Human-readable terminal report. Every untrusted string goes through ``clean``."""

from __future__ import annotations

from rich.console import Console
from rich.text import Text

from pluginspector.models import Finding, PluginReport, Report, Verdict
from pluginspector.report.dependencies import dependencies_line
from pluginspector.report.sanitize import clean

_VERDICT_STYLE = {
    Verdict.SAFE: "bold green",
    Verdict.CAUTION: "bold yellow",
    Verdict.DO_NOT_INSTALL: "bold red",
}
_LLM_TAGS = ("llm-confirmed", "llm-unconfirmed")
_SEV_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "dim"}


def _line(console: Console, *parts: tuple[str, str] | str) -> None:
    text = Text()
    for p in parts:
        if isinstance(p, tuple):
            text.append(p[0], style=p[1])
        else:
            text.append(p)
    console.print(text, soft_wrap=True, highlight=False)


def _list(items: list[str]) -> str:
    return "; ".join(clean(i, 200) for i in items) if items else "none"


def _card(console: Console, pr: PluginReport) -> None:
    card = pr.capability_card
    prose = ", ".join(f"{k}: {v}" for k, v in sorted(card.model_visible_prose.items()))
    rows = [
        ("runs automatically", _list(card.runs_automatically)),
        ("launches processes", _list(card.launches_processes)),
        ("network", _list(card.network)),
        ("reads credentials", _list(card.reads_credentials)),
        ("writes outside project", _list(card.writes_outside_project)),
        ("model-visible prose", prose or "none"),
        ("unpinned sources", _list(card.unpinned_sources)),
    ]
    for label, value in rows:
        _line(console, f"  {label}: ", value)


def _finding(console: Console, f: Finding) -> None:
    where = ""
    if f.location:
        line = f":{f.location.start_line}" if f.location.start_line else ""
        where = f"  ({clean(f.location.path)}{line})"
    inert = " (inert here)" if f.inert else ""
    if f.baseline is not None:
        inert += f" (accepted: {clean(f.baseline.reason, 120)})"
    llm = "".join(f" [{t}]" for t in f.tags if t in _LLM_TAGS)
    _line(
        console,
        "    ",
        (f"[{f.severity.value.upper()}]", _SEV_STYLE[f.severity.value]),
        f" {f.rule_id}  {clean(f.message, 300)}{where}{inert}{llm}",
    )


def _llm(console: Console, pr: PluginReport) -> None:
    review, usage = pr.llm, pr.llm_usage
    if review is None:
        return
    who = f"{clean(usage.provider)}, {clean(usage.model)}" if usage else "LLM"
    _line(
        console,
        f"  LLM review ({who}): {review.confirmed} confirmed, {review.disputed} disputed"
        f" (static verdict {review.static_verdict.value}, score {review.static_score})",
    )
    if review.summary:
        _line(console, f"  summary: {clean(review.summary, 600)}")
    if review.issues:
        reasons = ", ".join(sorted({clean(i.reason) for i in review.issues}))
        _line(console, ("  LLM review incomplete: ", "yellow"), reasons)


def _plugin(console: Console, pr: PluginReport) -> None:
    p, risk = pr.plugin, pr.risk_assessment
    version = f" {clean(p.version)}" if p.version else ""
    targets = ", ".join(sorted(p.targets))
    _line(
        console,
        (f"{clean(p.name)}{version}", "bold"),
        f"  (targets: {targets})  Verdict: ",
        (risk.verdict.value, _VERDICT_STYLE[risk.verdict]),
        f" (score {risk.score})",
    )
    for reason in risk.reasons:
        _line(console, f"  reason: {clean(reason)}")
    _card(console, pr)
    _llm(console, pr)
    if pr.dependencies is not None:
        _line(console, f"  dependencies: {dependencies_line(pr.dependencies)}")
    groups: dict[str, list[Finding]] = {}
    for f in pr.findings:
        groups.setdefault(f.component_id or "(plugin)", []).append(f)
    if not groups:
        _line(console, "  findings: none")
    ordered = sorted(groups.items(), key=lambda kv: (-max(f.severity.rank for f in kv[1]), kv[0]))
    for cid, findings in ordered:
        _line(console, f"  {clean(cid)}")
        for f in sorted(findings, key=lambda f: (-f.severity.rank, f.rule_id, f.message)):
            _finding(console, f)
    done = pr.analysis_completeness
    if not done.complete:
        reasons = ", ".join(sorted({clean(i.reason) for i in done.issues})) or "unknown"
        _line(
            console, ("  scan incomplete: ", "yellow"), f"{reasons} (coverage {done.coverage:.0%})"
        )


def render_terminal(report: Report, console: Console) -> None:
    for i, pr in enumerate(report.plugins):
        if i:
            console.print()
        _plugin(console, pr)
    for err in report.errors:
        _line(console, ("error: ", "bold red"), clean(err))


def render_cards(report: Report, console: Console) -> None:
    """Only the capability cards, one block per plugin."""
    for i, pr in enumerate(report.plugins):
        if i:
            console.print()
        p = pr.plugin
        version = f" {clean(p.version)}" if p.version else ""
        targets = ", ".join(sorted(p.targets))
        _line(console, (f"{clean(p.name)}{version}", "bold"), f"  (targets: {targets})")
        _card(console, pr)
    for err in report.errors:
        _line(console, ("error: ", "bold red"), clean(err))
