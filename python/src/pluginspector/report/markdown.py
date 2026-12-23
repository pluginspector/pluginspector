"""The Markdown report: verdict, capability card and findings per plugin, for PRs and issues.

Every untrusted string goes through ``clean_md``.
"""

from __future__ import annotations

from pluginspector import __version__
from pluginspector.models import CapabilityCard, Finding, PluginReport, Report
from pluginspector.report.dependencies import dependencies_line
from pluginspector.report.sanitize import clean_md

INERT_SUMMARY = "Inert (not loaded by the target clients)"
_HEADER = "| Severity | Rule | Where | What |\n|---|---|---|---|"


def _where(f: Finding) -> str:
    if f.location is None:
        return ""
    line = f":{f.location.start_line}" if f.location.start_line else ""
    return clean_md(f.location.path) + line


def _sort_key(f: Finding) -> tuple[int, str, str, int]:
    path = f.location.path if f.location else ""
    line = f.location.start_line if f.location and f.location.start_line else 0
    return (-f.severity.rank, f.rule_id, path, line)


def _table(findings: list[Finding]) -> list[str]:
    rows = [_HEADER]
    for f in sorted(findings, key=_sort_key):
        what = clean_md(f.message, 300)
        if "llm-unconfirmed" in f.tags:
            what += " *(disputed by the LLM review)*"
        elif "llm-confirmed" in f.tags:
            what += " *(confirmed by the LLM review)*"
        rows.append(f"| {f.severity.value.upper()} | {f.rule_id} | {_where(f)} | {what} |")
    return rows


def _card(card: CapabilityCard) -> list[str]:
    def items(values: list[str]) -> str:
        return "; ".join(clean_md(v, 200) for v in values)

    prose = ", ".join(f"{clean_md(k)}: {v}" for k, v in sorted(card.model_visible_prose.items()))
    rows = [
        ("Runs automatically", items(card.runs_automatically)),
        ("Launches processes", items(card.launches_processes)),
        ("Network", items(card.network)),
        ("Reads credentials", items(card.reads_credentials)),
        ("Writes outside the project", items(card.writes_outside_project)),
        ("Model-visible prose", prose),
        ("Unpinned sources", items(card.unpinned_sources)),
    ]
    out = [f"- {label}: {value}" for label, value in rows if value]
    return out or ["- Nothing notable."]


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


def _plugin(pr: PluginReport) -> list[str]:
    p, risk = pr.plugin, pr.risk_assessment
    version = f" {clean_md(p.version)}" if p.version else ""
    targets = ", ".join(sorted(p.targets))
    out = [
        f"## {clean_md(p.name)}{version}",
        "",
        f"**Verdict: {risk.verdict.value}** · score {risk.score}/100 · targets: {targets}",
    ]
    if risk.reasons:
        out += [""] + [f"- {clean_md(r)}" for r in risk.reasons]
    out += ["", "### What it can do", "", *_card(pr.capability_card)]
    if pr.dependencies is not None:
        out.append(f"- Dependencies: {dependencies_line(pr.dependencies)}")
    out += _llm(pr)
    out += ["", "### Findings", ""]
    live = [f for f in pr.findings if not f.inert and f.baseline is None]
    inert = [f for f in pr.findings if f.inert]
    accepted = [f for f in pr.findings if not f.inert and f.baseline is not None]
    out += _table(live) if live else ["No active findings."]
    if accepted:
        out += [
            "",
            f"<details><summary>{len(accepted)} accepted in the baseline</summary>",
            "",
            *_table(accepted),
            "",
            "</details>",
        ]
    if inert:
        out += [
            "",
            f"<details><summary>{INERT_SUMMARY}</summary>",
            "",
            *_table(inert),
            "",
            "</details>",
        ]
    c = pr.analysis_completeness
    if not c.complete:
        reasons = "; ".join(
            clean_md(f"{i.reason}" + (f" ({i.path})" if i.path else "")) for i in c.issues
        )
        out += ["", f"> Scan incomplete (coverage {c.coverage:.0%}): {reasons}"]
    return out


def to_markdown(report: Report) -> str:
    out = [
        "# PluginSpector report",
        "",
        f"Target: {clean_md(report.target)} · PluginSpector {__version__}",
    ]
    for pr in report.plugins:
        out += ["", *_plugin(pr)]
    if report.errors:
        out += ["", "## Errors", ""] + [f"- {clean_md(e)}" for e in report.errors]
    return "\n".join(out) + "\n"
