"""Human-readable terminal report. Every untrusted string goes through ``clean``.

The order is the reader's: verdict, reason, what the plugin can do, each problem with its fix,
and whether the check passed. ``details`` adds everything else the scan knows.
"""

from __future__ import annotations

import textwrap

from rich.console import Console
from rich.text import Text

from pluginspector.analyzers.files import COMPILED, PACKED
from pluginspector.analyzers.manifest import MISSING_FILES
from pluginspector.exit import Gates, failure
from pluginspector.follow import LINK_NOT_FOLLOWED
from pluginspector.models import Finding, PluginReport, Report, Verdict
from pluginspector.report.dependencies import dependencies_line
from pluginspector.report.explain import (
    Problem,
    abilities,
    advice,
    by_risk,
    followed,
    found,
    headline,
    limits,
    nothing_found,
    split,
    tally,
)
from pluginspector.report.sanitize import clean

_WIDTH = 96  # our own sentences wrap here; paths and commands never do, so they can be copied
_SHOWN = 3
_VERDICT_STYLE = {
    Verdict.SAFE: "bold green",
    Verdict.CAUTION: "bold yellow",
    Verdict.DO_NOT_INSTALL: "bold red",
}
_MARKS = {Verdict.SAFE: "\u2713", Verdict.CAUTION: "!", Verdict.DO_NOT_INSTALL: "\u2717"}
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
        ("  of those, only if used", _list(card.launches_optional)),
        ("connects by default", _list(card.connects_by_default)),
        ("connects only if used", _list(card.connects_optional)),
        ("only names these hosts", _list(card.names_hosts)),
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


def _mark(console: Console, verdict: Verdict) -> str:
    """The verdict's sign, left out where the terminal's encoding does not have it."""
    mark = _MARKS[verdict]
    try:
        mark.encode(console.encoding or "ascii")
    except (UnicodeEncodeError, LookupError):
        return ""
    return f"{mark} "


def _prose(console: Console, label: str, text: str) -> None:
    """One of our own sentences, wrapped under its label."""
    width = min(console.width, _WIDTH) - 14
    first, *rest = textwrap.wrap(text, max(width, 30)) or [""]
    _line(console, (f"     {label:<7}", "dim"), first)
    for line in rest:
        _line(console, " " * 12, line)


def _sentence(console: Console, text: str) -> None:
    for line in textwrap.wrap(text, max(min(console.width, _WIDTH) - 2, 40)):
        _line(console, f"  {line}")


def _brief_card(console: Console, pr: PluginReport) -> None:
    if not abilities(pr.capability_card):
        _sentence(console, nothing_found(pr))
    _rows(console, "What it can do", abilities(pr.capability_card))
    if links := followed(pr):
        console.print()
        _rows(console, "Links it tells the agent to use, scanned too", links)
    if outside := limits(pr):
        console.print()
        _rows(console, "Not checked: outside the plugin's files", outside)


def _rows(console: Console, title: str, found: list[tuple[str, list[str]]]) -> None:
    rows = []
    for label, items in found:
        rows += [(label if i == 0 else "", v) for i, v in enumerate(items[:_SHOWN])]
        if len(items) > _SHOWN:
            rows.append(("", f"and {len(items) - _SHOWN} more"))
    if not rows:
        return
    _line(console, (f"  {title}", "bold"))
    width = max(len(label) for label, _ in rows)
    for label, value in rows:
        _line(console, (f"     {label:<{width}}  ", "dim"), clean(value, 160))


def _problem(console: Console, n: int, p: Problem) -> None:
    console.print()
    _line(
        console,
        f"  {n}. ",
        (p.severity.value.upper(), _SEV_STYLE[p.severity.value]),
        "  ",
        (clean(p.title), "bold"),
        (f"  {p.rule_id}", "dim"),
        *(f" [{t}]" for t in p.findings[0].tags if t in _LLM_TAGS),
    )
    shown = [f for f in p.findings if f.location or found(f)]
    for i, f in enumerate(shown[:_SHOWN]):
        line = f":{f.location.start_line}" if f.location and f.location.start_line else ""
        where = f"{clean(f.location.path)}{line}" if f.location else ""
        _line(console, (f"     {'where' if i == 0 else '':<7}", "dim"), where)
        if text := found(f):
            _line(console, (f"     {'found' if i == 0 else '':<7}", "dim"), clean(text, 200))
    if len(shown) > _SHOWN:
        _line(console, " " * 12, f"and {len(shown) - _SHOWN} more places")
    if p.why:
        _prose(console, "why", p.why)
    if p.fix:
        _prose(console, "fix", p.fix)
    if p.also:
        also = ", ".join(f"{_same(o.title)} ({o.rule_id})" for o in p.also)
        _prose(console, "also", also)


def _clients(pr: PluginReport) -> str:
    return " or ".join(sorted(pr.plugin.targets))


def _same(title: str) -> str:
    return clean(title[:1].lower() + title[1:])


def _head(console: Console, pr: PluginReport) -> None:
    p, risk = pr.plugin, pr.risk_assessment
    version = f" {clean(p.version)}" if p.version else ""
    change = f"  ({pr.change})" if pr.change else ""
    _line(
        console,
        (f"{_mark(console, risk.verdict)}{risk.verdict.value}", _VERDICT_STYLE[risk.verdict]),
        "  ",
        (f"{clean(p.name)}{version}", "bold"),
        (f"{change}  risk {risk.score}/100, for {', '.join(sorted(p.targets))}", "dim"),
    )


def _plugin(console: Console, pr: PluginReport) -> None:
    risk = pr.risk_assessment
    _head(console, pr)
    _sentence(console, f"{headline(pr)} {advice(risk.verdict)}")
    done = pr.analysis_completeness
    if not done.complete:
        reasons = ", ".join(sorted({clean(i.reason) for i in done.issues})) or "unknown"
        _line(
            console, ("  scan incomplete: ", "yellow"), f"{reasons} (coverage {done.coverage:.0%})"
        )
        # What to do about it: the one reason that a reader can act on.
        for issue in [
            i
            for i in done.issues
            if i.reason in (MISSING_FILES, COMPILED, PACKED, LINK_NOT_FOLLOWED) and i.detail
        ][:3]:
            _line(console, f"  {clean(issue.detail or '')}")
    console.print()
    _brief_card(console, pr)
    _llm(console, pr)
    main, minor = split(pr)
    for n, p in enumerate(main, start=1):
        _problem(console, n, p)
    if minor:
        n = len(minor)
        ids = ", ".join(p.rule_id for p in minor[:8]) + (", …" if n > 8 else "")
        console.print()
        _line(console, (f"  {n} minor point{'s' if n != 1 else ''}: {ids}", "dim"))
    # Left out of the verdict, so said: silence would read as "looked at and fine".
    aside = [
        (
            sum(f.baseline is not None and not f.inert for f in pr.findings),
            "accepted in the baseline",
        ),
        (sum(f.inert for f in pr.findings), f"in files {_clients(pr)} does not load"),
    ]
    for n, what in aside:
        if n:
            _line(console, (f"  {n} finding{'s' if n != 1 else ''} {what}", "dim"))
    if pr.dependencies is not None:
        _line(console, (f"  dependencies: {dependencies_line(pr.dependencies)}", "dim"))


def _details(console: Console, pr: PluginReport) -> None:
    """Everything, one line each: for a reviewer, or a search through the output."""
    _head(console, pr)
    for reason in pr.risk_assessment.reasons:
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
    for issue in done.issues:
        where = f" ({clean(issue.path)})" if issue.path else ""
        _line(console, ("  scan incomplete: ", "yellow"), f"{clean(issue.reason)}{where}")


def _result(console: Console, report: Report, gates: Gates, details: bool) -> None:
    """Whether the check passed, and the one next step that fits."""
    failed = [(pr.plugin.name, why) for pr in report.plugins if (why := failure(pr, gates))]
    console.print()
    if failed:
        name, why = failed[0]
        more = f", and {len(failed) - 1} more" if len(failed) > 1 else ""
        _line(console, ("Check failed", "bold red"), f": {clean(name)}, {why}{more} (exit 1)")
    else:
        risky = any(pr.risk_assessment.verdict is not Verdict.SAFE for pr in report.plugins)
        note = " Add --fail-on high to be stricter." if risky and gates.fail_on is None else ""
        _line(console, ("Check passed", "bold green"), f" (exit 0).{note}")
    if not details and any(pr.findings for pr in report.plugins):
        _line(console, ("More: --details, or --report html=report.html", "dim"))


def render_terminal(
    report: Report, console: Console, *, details: bool = False, gates: Gates | None = None
) -> None:
    plugins = by_risk(report)
    quiet: list[PluginReport] = []
    if len(plugins) > 1:
        _line(console, (tally(report), "bold"))
        console.print()
        if not details:  # nothing to read about these: one line each, after the others
            quiet = [pr for pr in plugins if pr.risk_assessment.verdict is Verdict.SAFE]
            plugins = [pr for pr in plugins if pr not in quiet]
    for i, pr in enumerate(plugins):
        if i:
            console.print()
        (_details if details else _plugin)(console, pr)
    if quiet and plugins:
        console.print()
    for pr in quiet:
        _head(console, pr)
    for err in report.errors:
        _line(console, ("note: ", "yellow"), clean(err))
    if not report.plugins and not report.errors:
        _line(console, "No plugins found, so nothing was checked.")
    if gates is not None and report.plugins:
        _result(console, report, gates, details)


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
