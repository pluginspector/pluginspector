"""The HTML report: one self-contained page for a marketplace reviewer.

No scripts, no external resources (a CSP of ``default-src 'none'`` enforces it), works
printed and in dark mode. Every string from the report goes through ``clean`` and then
``html.escape``; attributes are built only from the report's structure (indexes,
severities, verdicts), never from plugin text.
"""

from __future__ import annotations

from collections import defaultdict
from html import escape

from pluginspector import __version__
from pluginspector.models import (
    CapabilityCard,
    Component,
    Finding,
    Platform,
    PluginReport,
    Report,
    Verdict,
)
from pluginspector.report.dependencies import dependencies_line
from pluginspector.report.sanitize import clean

CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"
CLIENTS = {
    Platform.BOB: "Bob",
    Platform.CLAUDE: "Claude Code",
    Platform.CODEX: "Codex",
    Platform.COPILOT: "Copilot CLI",
    Platform.GEMINI: "Gemini CLI",
    Platform.PORTABLE: "the portable format",
}
_KIND_LABELS = {
    "mcp_server": "MCP server",
    "mcp_catalog": "MCP catalog entry",
    "lsp": "LSP server",
    "app": "App",
    "output_style": "Output style",
    "context_file": "Context file",
}
_RANK = {Verdict.SAFE: 0, Verdict.CAUTION: 1, Verdict.DO_NOT_INSTALL: 2}
_VERDICT_CLASS = {Verdict.SAFE: "safe", Verdict.CAUTION: "caution", Verdict.DO_NOT_INSTALL: "dni"}

STYLE = """
:root {
  --ink: #1f2933; --muted: #52606d; --rule: #d9dee5; --paper: #ffffff; --wash: #f3f5f8;
  --safe: #1e7a4f; --caution: #9a5b00; --dni: #b42318;
  --critical: #8a1c14; --high: #b42318; --medium: #9a5b00; --low: #3e5c76; --info: #52606d;
  color-scheme: light dark;
}
@media (prefers-color-scheme: dark) {
  :root {
    --ink: #e4e7eb; --muted: #9aa5b1; --rule: #3e4c59; --paper: #14191f; --wash: #1d242c;
    --safe: #5fc694; --caution: #f0b35b; --dni: #f2877e;
    --critical: #ff9b92; --high: #f2877e; --medium: #f0b35b; --low: #9ec5e8; --info: #9aa5b1;
  }
}
* { box-sizing: border-box; }
html { background: var(--paper); color: var(--ink); }
body {
  margin: 0 auto; padding: 2.5rem 1.5rem 4rem; max-width: 60rem;
  font: 16px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
code, .path { font: 0.9em/1.4 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  overflow-wrap: anywhere; }
h1, h2, h3, h4 { line-height: 1.25; margin: 0; }
h1 { font-size: 1.6rem; font-weight: 650; overflow-wrap: anywhere; }
h2 { font-size: 1.35rem; font-weight: 650; overflow-wrap: anywhere; }
h3 { font-size: 1.05rem; font-weight: 650; margin: 2rem 0 0.75rem; }
h4 { font-size: 0.95rem; font-weight: 600; margin: 1.5rem 0 0.5rem; }
p { margin: 0.4rem 0; }
.report-head { border-bottom: 2px solid var(--ink); padding-bottom: 1rem; margin-bottom: 2rem; }
.report-head .tool, .muted { color: var(--muted); }
.index { padding: 0; list-style: none; margin: 0 0 2.5rem; border-top: 1px solid var(--rule); }
.index li { display: flex; gap: 1rem; justify-content: space-between; align-items: baseline;
  padding: 0.45rem 0; border-bottom: 1px solid var(--rule); }
.index a { color: inherit; }
.tag { font-size: 0.8rem; font-weight: 700; white-space: nowrap; }
.tag.safe { color: var(--safe); }
.tag.caution { color: var(--caution); }
.tag.dni { color: var(--dni); }
.plugin { padding-top: 1rem; margin-bottom: 4rem; }
.plugin + .plugin { border-top: 1px solid var(--rule); padding-top: 2.5rem; }
.plugin-head { display: flex; gap: 1.5rem; justify-content: space-between;
  align-items: flex-start; }
.version { font-weight: 400; color: var(--muted); }
.stamp {
  flex: none; min-width: 11rem; text-align: center; padding: 0.6rem 1rem 0.7rem;
  border: 3px solid currentColor; border-radius: 6px; transform: rotate(-1.5deg);
}
.stamp .verdict { display: block; font-size: 1.15rem; font-weight: 800; letter-spacing: 0.04em; }
.stamp .score { display: block; font-size: 0.85rem; }
.stamp .score b { font-size: 1.6rem; font-weight: 800; }
.stamp.safe { color: var(--safe); } .stamp.caution { color: var(--caution); }
.stamp.dni { color: var(--dni); }
.reasons { margin: 1rem 0 0; padding-left: 1.2rem; }
.card { display: grid; grid-template-columns: minmax(10rem, 14rem) 1fr; gap: 0;
  margin: 0; border-top: 1px solid var(--rule); }
.card dt, .card dd { margin: 0; padding: 0.55rem 0; border-bottom: 1px solid var(--rule); }
.card dt { font-weight: 600; padding-right: 1rem; }
.card ul { margin: 0; padding-left: 1.1rem; }
.card .none { color: var(--muted); }
.note { background: var(--wash); border-left: 4px solid var(--caution); padding: 0.6rem 0.9rem;
  margin: 1rem 0; }
.findings { list-style: none; padding: 0; margin: 0; }
.finding { border-left: 4px solid var(--sev); padding: 0.45rem 0 0.55rem 0.9rem;
  margin: 0 0 0.6rem; }
.finding .head { display: flex; flex-wrap: wrap; gap: 0.25rem 0.75rem; align-items: baseline; }
.finding .sev { color: var(--sev); font-weight: 700; font-size: 0.85rem; min-width: 4.5rem; }
.finding .rule { font-weight: 600; }
.finding .where { color: var(--muted); font-size: 0.88rem; }
.finding .extra { color: var(--muted); font-size: 0.88rem; font-style: italic; }
.sev-critical { --sev: var(--critical); } .sev-high { --sev: var(--high); }
.sev-medium { --sev: var(--medium); } .sev-low { --sev: var(--low); }
.sev-info { --sev: var(--info); }
details { margin: 1rem 0; border: 1px solid var(--rule); border-radius: 6px;
  padding: 0.5rem 0.9rem; }
summary { cursor: pointer; font-weight: 600; }
.errors li { overflow-wrap: anywhere; }
footer { margin-top: 3rem; padding-top: 1rem; border-top: 1px solid var(--rule);
  color: var(--muted); font-size: 0.88rem; }
@media (max-width: 40rem) {
  .plugin-head { flex-direction: column; }
  .card { grid-template-columns: 1fr; }
  .card dt { border-bottom: 0; padding-bottom: 0; }
}
@media print {
  :root { --paper: #fff; --ink: #000; --wash: #fff; }
  body { padding: 0; max-width: none; font-size: 11pt; }
  .stamp { transform: none; }
  .finding, .card dt, .card dd { break-inside: avoid; }
  details { border: 0; padding: 0; }
  details > summary { list-style: none; }
}
"""


def _e(value: object, max_len: int | None = None) -> str:
    return escape(clean(str(value), max_len), quote=True)


def _clients(platforms: list[Platform] | set[Platform]) -> str:
    names = [CLIENTS.get(p, p.value) for p in sorted(platforms)]
    return ", ".join(_e(n) for n in names) or "no client"


def _where(f: Finding) -> str:
    if f.location is None:
        return ""
    line = f":{f.location.start_line}" if f.location.start_line else ""
    return f'<p class="where"><code>{_e(f.location.path)}{line}</code></p>'


def _sort_key(f: Finding) -> tuple[int, str, str, int]:
    path = f.location.path if f.location else ""
    line = f.location.start_line if f.location and f.location.start_line else 0
    return (-f.severity.rank, f.rule_id, path, line)


def _detail(f: Finding) -> str:
    """The message without the title it usually starts with (the title is shown already)."""
    prefix = f"{f.title}: "
    return f.message[len(prefix) :] if f.message.startswith(prefix) else f.message


def _finding(f: Finding) -> str:
    extra = ""
    if "llm-unconfirmed" in f.tags:
        extra = '<p class="extra">Disputed by the LLM review.</p>'
    elif "llm-confirmed" in f.tags:
        extra = '<p class="extra">Confirmed by the LLM review.</p>'
    if f.baseline is not None:
        until = f" until {f.baseline.expires.isoformat()}" if f.baseline.expires else ""
        extra += f'<p class="extra">Accepted{until}: {_e(f.baseline.reason, 300)}</p>'
    return (
        f'<li class="finding sev-{f.severity.value}">'
        f'<p class="head"><span class="sev">{f.severity.value.capitalize()}</span>'
        f'<span class="rule">{_e(f.rule_id)}</span><span class="title">{_e(f.title)}</span></p>'
        f"<p>{_e(_detail(f), 600)}</p>{_where(f)}{extra}</li>"
    )


def _component_label(c: Component | None) -> str:
    if c is None:
        return "Plugin-wide"
    kind = _KIND_LABELS.get(c.kind.value, c.kind.value.replace("_", " ").capitalize())
    where = f"<code>{_e(c.location.path)}</code>"
    return f'{_e(kind)} {_e(c.name)} <span class="muted">in</span> {where}'


def _grouped(findings: list[Finding], components: dict[str, Component]) -> str:
    groups: dict[str | None, list[Finding]] = defaultdict(list)
    for f in findings:
        groups[f.component_id if f.component_id in components else None].append(f)

    def order(cid: str | None) -> tuple[int, int, str]:
        worst = max(f.severity.rank for f in groups[cid])
        return (-worst, cid is None, cid or "")

    out = []
    for cid in sorted(groups, key=order):
        items = "".join(_finding(f) for f in sorted(groups[cid], key=_sort_key))
        label = _component_label(components.get(cid) if cid else None)
        out.append(f'<h4>{label}</h4><ol class="findings">{items}</ol>')
    return "".join(out)


def _flat(findings: list[Finding]) -> str:
    items = "".join(_finding(f) for f in sorted(findings, key=_sort_key))
    return f'<ol class="findings">{items}</ol>'


def _card(card: CapabilityCard) -> str:
    def items(values: list[str]) -> str:
        if not values:
            return '<span class="none">Nothing found.</span>'
        return "<ul>" + "".join(f"<li><code>{_e(v, 300)}</code></li>" for v in values) + "</ul>"

    prose = [
        f"{k}: {v} block{'s' if v != 1 else ''}"
        for k, v in sorted(card.model_visible_prose.items())
    ]
    rows = [
        ("Runs without asking", items(card.runs_automatically)),
        ("Launches processes", items(card.launches_processes)),
        ("Network", items(card.network)),
        ("Reads credentials", items(card.reads_credentials)),
        ("Writes outside the project", items(card.writes_outside_project)),
        ("Text the model reads", items(prose)),
        ("Unpinned sources", items(card.unpinned_sources)),
    ]
    return '<dl class="card">' + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>"


def _llm(pr: PluginReport) -> str:
    review, usage = pr.llm, pr.llm_usage
    if review is None:
        return ""
    who = f"{_e(usage.provider)} ({_e(usage.model)})" if usage else "an LLM"
    out = [
        "<h3>LLM review</h3>",
        f"<p>Reviewed by {who}: {review.confirmed} confirmed, {review.disputed} disputed. "
        f"Static verdict: {review.static_verdict.value}, score {review.static_score}.</p>",
    ]
    if review.summary:
        out.append(f"<p>{_e(review.summary, 1200)}</p>")
    if review.issues:
        reasons = ", ".join(sorted({_e(i.reason) for i in review.issues}))
        out.append(f'<p class="note">Not fully reviewed: {reasons}.</p>')
    return "".join(out)


def _plugin(n: int, pr: PluginReport) -> str:
    p, risk = pr.plugin, pr.risk_assessment
    verdict = _VERDICT_CLASS[risk.verdict]
    version = f' <span class="version">{_e(p.version)}</span>' if p.version else ""
    out = [
        f'<section class="plugin" id="plugin-{n}" aria-labelledby="plugin-{n}-name">',
        '<header class="plugin-head"><div>',
        f'<h2 id="plugin-{n}-name">{_e(p.name)}{version}</h2>',
        f'<p class="muted">Judged for {_clients(p.targets)}.</p></div>',
        f'<p class="stamp {verdict}"><span class="verdict">{risk.verdict.value}</span>'
        f'<span class="score"><b>{risk.score}</b> / 100</span></p></header>',
    ]
    if risk.reasons:
        out.append(
            '<ul class="reasons">' + "".join(f"<li>{_e(r)}</li>" for r in risk.reasons) + "</ul>"
        )
    c = pr.analysis_completeness
    if not c.complete:
        issues = "; ".join(
            _e(i.reason) + (f" (<code>{_e(i.path)}</code>)" if i.path else "") for i in c.issues
        )
        out.append(
            f'<p class="note">Scan incomplete, coverage {c.coverage:.0%}: {issues}. '
            "Parts of this plugin were not analyzed.</p>"
        )
    out += ["<h3>What it can do</h3>", _card(pr.capability_card)]
    if pr.dependencies is not None:
        out.append(f"<p>Dependencies: {_e(dependencies_line(pr.dependencies))}</p>")
    out.append(_llm(pr))
    components = {comp.id: comp for comp in p.components}
    live = [f for f in pr.findings if not f.inert and f.baseline is None]
    accepted = [f for f in pr.findings if not f.inert and f.baseline is not None]
    inert = [f for f in pr.findings if f.inert]
    out.append("<h3>Findings</h3>")
    out.append(_grouped(live, components) if live else "<p>No active findings.</p>")
    if accepted:
        out.append(
            f"<details><summary>{len(accepted)} accepted in the baseline</summary>"
            f"{_flat(accepted)}</details>"
        )
    if inert:
        out.append(
            f"<details><summary>{len(inert)} inert: not loaded by the clients it is judged for"
            f"</summary>{_flat(inert)}</details>"
        )
    out.append("</section>")
    return "".join(out)


def _summary(report: Report) -> str:
    n = len(report.plugins)
    if n == 0:
        return "<p>No plugins were scanned.</p>"
    counts = {
        v: sum(1 for pr in report.plugins if pr.risk_assessment.verdict == v) for v in Verdict
    }
    parts = [
        f"{counts[v]} {v.value}"
        for v in (Verdict.DO_NOT_INSTALL, Verdict.CAUTION, Verdict.SAFE)
        if counts[v]
    ]
    return f"<p>{n} plugin{'s' if n != 1 else ''}: {', '.join(parts)}.</p>"


def _index(report: Report) -> str:
    if len(report.plugins) < 2:
        return ""
    rows = []
    numbered = list(enumerate(report.plugins, start=1))
    # Worst first: the index is where a reviewer decides what to read.
    numbered.sort(key=lambda t: (-_RANK[t[1].risk_assessment.verdict], -t[1].risk_assessment.score))
    for n, pr in numbered:
        risk = pr.risk_assessment
        rows.append(
            f'<li><a href="#plugin-{n}">{_e(pr.plugin.name)}</a>'
            f'<span class="tag {_VERDICT_CLASS[risk.verdict]}">'
            f"{risk.verdict.value}, {risk.score}</span></li>"
        )
    return f'<nav aria-label="Plugins"><ol class="index">{"".join(rows)}</ol></nav>'


def to_html(report: Report) -> str:
    when = report.generated_at.isoformat()
    shown = report.generated_at.strftime("%Y-%m-%d %H:%M UTC")
    errors = ""
    if report.errors:
        items = "".join(f"<li>{_e(e, 600)}</li>" for e in report.errors)
        errors = f'<section><h3>Errors</h3><ul class="errors">{items}</ul></section>'
    plugins = "".join(_plugin(n, pr) for n, pr in enumerate(report.plugins, start=1))
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en"><head>'
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">'
        '<meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="referrer" content="no-referrer">'
        f"<title>PluginSpector report: {_e(report.target, 120)}</title>"
        f"<style>{STYLE}</style></head><body>"
        '<header class="report-head">'
        f'<p class="tool">PluginSpector {_e(__version__)} report</p>'
        f"<h1>{_e(report.target, 300)}</h1>{_summary(report)}</header>"
        f"{_index(report)}<main>{plugins}</main>{errors}"
        f'<footer><p>Generated by PluginSpector {_e(__version__)} on <time datetime="{when}">'
        f"{shown}</time>. A static scan: the plugin was read, never run. Verdicts describe "
        "what the files allow, not what their author intends.</p></footer>"
        "</body></html>\n"
    )
