"""The Markdown report, read first of all as a pull request comment.

What needs a decision comes first, each problem with its fix; what is unchanged or fine folds
away. Every untrusted string goes through ``clean_md``.
"""

from __future__ import annotations

from pluginspector import __version__
from pluginspector.exit import Gates, failure
from pluginspector.models import Finding, PluginReport, Report, Verdict
from pluginspector.report.dependencies import dependencies_line
from pluginspector.report.explain import (
    RULE_PAGE,
    Problem,
    abilities,
    by_risk,
    followed,
    found,
    headline,
    limits,
    nothing_found,
    place,
    split,
    tally,
)
from pluginspector.report.sanitize import clean_md

INERT_SUMMARY = "Inert (not loaded by the target clients)"
_MARK = {Verdict.SAFE: "✅", Verdict.CAUTION: "⚠️", Verdict.DO_NOT_INSTALL: "⛔"}
_SHOWN = 3


def _ours(text: str) -> str:
    """A sentence of the rule catalog: its `code` stays code, a pipe does not end a cell."""
    return text.replace("|", "\\|").replace("<", "&lt;")


def _rule(rule_id: str) -> str:
    return f"[{rule_id}]({RULE_PAGE.format(rule_id)})"


def _fold(summary: str, body: list[str]) -> list[str]:
    return ["", f"<details><summary>{summary}</summary>", "", *body, "", "</details>"]


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}{'s' if n != 1 else ''}"


def _review(f: Finding) -> str:
    if "llm-unconfirmed" in f.tags:
        return " *(disputed by the LLM review)*"
    return " *(confirmed by the LLM review)*" if "llm-confirmed" in f.tags else ""


def _places(p: Problem) -> str:
    shown = "<br>".join(clean_md(x) for x in p.places[:_SHOWN])
    more = len(p.places) - _SHOWN
    return f"{shown}<br>and {more} more" if more > 0 else shown


def _table(problems: list[Problem]) -> list[str]:
    rows = ["| Severity | Problem | Where | How to fix it |", "|---|---|---|---|"]
    for p in problems:
        what = f"{clean_md(p.title)}{_review(p.findings[0])} ({_rule(p.rule_id)})"
        rows.append(f"| {p.severity.value.upper()} | {what} | {_places(p)} | {_ours(p.fix)} |")
    return rows


def _why(problems: list[Problem]) -> list[str]:
    """What exactly was found, and why it matters: for whoever wants to check it."""
    out = []
    for p in problems:
        out.append(f"- **{clean_md(p.title)}.** {_ours(p.why)}")
        for f in p.findings[:_SHOWN]:
            if text := found(f):
                at = f"{clean_md(place(f))}: " if place(f) else ""
                out.append(f"  - {at}{clean_md(text, 300)}")
        if p.also:
            also = ", ".join(f"{clean_md(o.title)} ({_rule(o.rule_id)})" for o in p.also)
            out.append(f"  - The same place also matches: {also}")
    return out


def _flat(findings: list[Finding]) -> list[str]:
    rows = ["| Severity | Rule | Where | What |", "|---|---|---|---|"]
    for f in sorted(findings, key=lambda f: (-f.severity.rank, f.rule_id, place(f))):
        what = clean_md(f.message, 300) + _review(f)
        if f.baseline is not None:
            what += f" *(accepted: {clean_md(f.baseline.reason, 120)})*"
        where = clean_md(place(f))
        rows.append(f"| {f.severity.value.upper()} | {_rule(f.rule_id)} | {where} | {what} |")
    return rows


def _card(pr: PluginReport) -> list[str]:
    return _items(abilities(pr.capability_card)) or [f"- {nothing_found(pr)}"]


def _items(found: list[tuple[str, list[str]]]) -> list[str]:
    out = []
    for label, values in found:
        more = f"; and {len(values) - _SHOWN} more" if len(values) > _SHOWN else ""
        shown = "; ".join(clean_md(v, 160) for v in values[:_SHOWN])
        out.append(f"- {label[:1].upper()}{label[1:]}: {shown}{more}")
    return out


def _llm(pr: PluginReport) -> list[str]:
    review, usage = pr.llm, pr.llm_usage
    if review is None:
        return []
    who = f"{clean_md(usage.provider)}, {clean_md(usage.model)}" if usage else "LLM"
    out = [
        "",
        "### LLM review",
        "",
        f"- Reviewed by {who}: {review.confirmed} confirmed, {review.disputed} disputed.",
        f"- Static verdict: {review.static_verdict.value} (score {review.static_score}).",
    ]
    if review.summary:
        out.append(f"- Summary: {clean_md(review.summary, 600)}")
    if review.issues:
        reasons = ", ".join(sorted({clean_md(i.reason) for i in review.issues}))
        out.append(f"- Not fully reviewed: {reasons}")
    return out


def _accepted(pr: PluginReport) -> int:
    return sum(f.baseline is not None and not f.inert for f in pr.findings)


def _name(pr: PluginReport) -> str:
    version = f" {clean_md(pr.plugin.version)}" if pr.plugin.version else ""
    return f"{clean_md(pr.plugin.name)}{version}"


def _plugin(pr: PluginReport, why_failed: str | None) -> list[str]:
    risk = pr.risk_assessment
    change = f" ({pr.change})" if pr.change else ""
    out = [
        f"## {_MARK[risk.verdict]} {_name(pr)}{change}: {risk.verdict.value}",
        "",
        f"**{clean_md(headline(pr))}**",
    ]
    if n := _accepted(pr):
        out += ["", f"{_count(n, 'finding')} accepted by a maintainer, see below."]
    if why_failed and why_failed != risk.verdict.value:
        out += ["", f"The check fails because {why_failed}."]
    main, minor = split(pr)
    if main:
        out += ["", *_table(main)]
    c = pr.analysis_completeness
    if not c.complete:
        reasons = "; ".join(
            clean_md(f"{i.reason}" + (f" ({i.path})" if i.path else "")) for i in c.issues
        )
        out += ["", f"> Scan incomplete (coverage {c.coverage:.0%}): {reasons}"]
    out += ["", "**What it can do**", "", *_card(pr)]
    if pr.dependencies is not None:
        out.append(f"- Dependencies: {dependencies_line(pr.dependencies)}")
    if links := _items(followed(pr)):
        out += ["", "**Links it tells the agent to use, scanned too**", "", *links]
    if outside := _items(limits(pr)):
        out += ["", "**Not checked: outside the plugin's files**", "", *outside]
    out += _llm(pr)
    if main:
        out += _fold("Why it matters, and what exactly was found", _why(main))
    if minor:
        rows = [f for p in minor for f in p.findings]
        out += _fold(_count(len(rows), "minor point"), _flat(rows))
    accepted = [f for f in pr.findings if not f.inert and f.baseline is not None]
    if accepted:
        out += _fold(f"{len(accepted)} accepted in the baseline", _flat(accepted))
    inert = [f for f in pr.findings if f.inert]
    if inert:
        out += _fold(INERT_SUMMARY, _flat(inert))
    targets = ", ".join(sorted(pr.plugin.targets))
    return [*out, "", f"<sub>Risk {risk.score}/100, judged for {targets}.</sub>"]


def to_markdown(report: Report, gates: Gates | None = None) -> str:
    """``gates`` are the ones that decide the exit code, so the title and the check agree."""
    rules = gates or Gates()
    failed = {id(pr): why for pr in report.plugins if (why := failure(pr, rules))}
    plugins = by_risk(report)
    # An unchanged plugin was approved as it is: it only matters when it fails the check. What
    # the pull request brings is always shown, so a reviewer sees what the check passed.
    quiet = [
        pr
        for pr in plugins
        if len(plugins) > 1
        and id(pr) not in failed
        and (
            pr.change == "unchanged"
            or (pr.change is None and pr.risk_assessment.verdict is Verdict.SAFE)
        )
    ]
    shown = [pr for pr in plugins if not any(pr is q for q in quiet)]
    if failed:
        title = "⛔ PluginSpector: check failed"
    elif any(pr.risk_assessment.verdict is not Verdict.SAFE for pr in shown):
        title = "⚠️ PluginSpector: passed, but read this"
    else:
        title = "✅ PluginSpector: check passed"
    out = [f"# {title}"]
    if len(plugins) != 1:
        out += ["", f"{tally(report)}."]
    for pr in shown:
        out += ["", *_plugin(pr, failed.get(id(pr)))]
    if quiet:
        rows = [
            f"- {_MARK[pr.risk_assessment.verdict]} {_name(pr)}: {pr.risk_assessment.verdict.value}"
            + (f" ({pr.change})" if pr.change else "")
            + (f", {_count(n, 'accepted finding')}" if (n := _accepted(pr)) else "")
            for pr in quiet
        ]
        label = "other plugin" if shown else "plugin"
        out += _fold(f"{_count(len(quiet), label)} with nothing to decide", rows)
    if failed:
        out += [
            "",
            "**Next:** fix the problems and push again. If a finding is acceptable, a maintainer "
            "can accept it with a reason: `pluginspector baseline`.",
        ]
    if report.errors:
        out += ["", "**Notes**", ""] + [f"- {clean_md(e)}" for e in report.errors]
    target = clean_md(report.target)
    out += ["", f"<sub>PluginSpector {__version__} · target: {target} · nothing was run</sub>"]
    return "\n".join(out) + "\n"
