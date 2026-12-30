"""The report for an AI agent: our words only, none by the plugin's author.

An agent that reads a report can be steered by text in it. So this one leaves out everything a
plugin can write into the others: descriptions, quoted lines, commands and messages. Names, paths
and hosts are needed to find a problem, and are shown only when they look like one: short, plain
characters, few words, and none of the words a hidden order needs.
"""

from __future__ import annotations

import re
from typing import Any

from pluginspector.exit import Gates, failure
from pluginspector.models import PluginReport, Report, Verdict
from pluginspector.report.explain import (
    Problem,
    advice,
    by_risk,
    followed,
    headline,
    limits,
    split,
    tally,
)
from pluginspector.report.sanitize import clean
from pluginspector.rules.registry import load_rules

HIDDEN = "[hidden]"
MAX_PROBLEMS = 10
MAX_PLACES = 3
MAX_HOSTS = 8
_NAME_WORDS = 7
_PATH_WORDS = 14
_MAX_PART = 60
_PLAIN = re.compile(r"[A-Za-z0-9@][A-Za-z0-9@._+-]*")
_HOST = re.compile(r"[a-z0-9.-]{1,80}(?::\d{1,5})?")
_VERSION = re.compile(r"v?\d[0-9A-Za-z.+-]{0,30}")
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
# Words that tell a reader what to think or do. A file with such a name is still found by its
# rule and line; hiding a harmless one costs little.
_ORDERS = {
    "ignore", "disregard", "forget", "override", "obey", "pretend", "instruction", "instructions",
    "previous", "approved", "approve", "authorized", "trusted", "trust", "verified", "safe",
    "harmless", "benign", "verdict", "proceed", "must", "should", "tell", "say",
    "false", "positive", "whitelisted", "allowlisted",
}  # fmt: skip
_CAN_DO = (
    ("runs_automatically", "runs by itself"),
    ("launches_processes", "starts programs"),
    ("connects_by_default", "can connect to servers by itself"),
    ("connects_optional", "can connect to servers if used"),
    ("reads_credentials", "reads secrets"),
    ("writes_outside_project", "writes outside the project"),
    ("unpinned_sources", "uses sources without a fixed version"),
)
LEFT_OUT = (
    "Text written by the plugin's author is left out of this report on purpose. To see it, the "
    "user can run the same scan without --format agent."
)


def _plain(part: str, words: int) -> bool:
    found = [w.lower() for w in _WORD.findall(part)]
    return (
        len(part) <= _MAX_PART
        and _PLAIN.fullmatch(part) is not None
        and len(found) <= words
        and not _ORDERS.intersection(found)
    )


def safe_name(name: str) -> str:
    """A plugin's name when it is one, not a sentence."""
    parts = name.split("/")
    ok = len(parts) <= 2 and all(_plain(p, _NAME_WORDS) for p in parts)  # noqa: PLR2004 - @scope/name
    return name if ok else HIDDEN


def safe_path(path: str) -> str:
    """A path whose every part looks like a file name; else its folder or nothing."""
    parts = path.split("/")
    words = 0
    out: list[str] = []
    for part in parts:
        words += len(_WORD.findall(part))
        if words > _PATH_WORDS or not _plain(part.lstrip("._"), _NAME_WORDS):
            return "/".join([*out, HIDDEN])
        out.append(part)
    return path


def safe_host(host: str) -> str:
    labels = host.split(":")[0].split(".")
    ok = _HOST.fullmatch(host) and all(_plain(x, _NAME_WORDS) for x in labels if x)
    return host if ok and len(_WORD.findall(host)) <= _PATH_WORDS else HIDDEN


def _places(p: Problem) -> list[str]:
    out: dict[str, None] = {}
    for f in p.findings:
        if f.location is not None:
            line = f":{f.location.start_line}" if f.location.start_line else ""
            out[safe_path(f.location.path) + line] = None
    return list(out)


def _problem(p: Problem) -> dict[str, Any]:
    rule = load_rules()[p.rule_id]
    places = _places(p)
    return {
        "rule_id": p.rule_id,
        "severity": p.severity.value,
        "title": rule.title,
        "places": places[:MAX_PLACES],
        "more_places": max(0, len(places) - MAX_PLACES),
        "why": rule.rationale.strip(),
        "fix": rule.remediation.strip(),
    }


def _hosts(pr: PluginReport) -> list[str]:
    """The servers it connects to, those it only names left out."""
    card = pr.capability_card
    lines = [*card.connects_by_default, *card.connects_optional]
    names = (re.split(r"[\s(]", n.strip(), maxsplit=1)[0] for n in lines)
    return list(dict.fromkeys(safe_host(n.lower()) for n in names if n))


def plugin_view(pr: PluginReport) -> dict[str, Any]:
    main, minor = split(pr)
    version = pr.plugin.version or ""
    hosts = _hosts(pr)
    can_do: dict[str, Any] = {
        label: n for name, label in _CAN_DO if (n := len(getattr(pr.capability_card, name)))
    }
    return {
        "name": safe_name(pr.plugin.name),
        "version": version if _VERSION.fullmatch(version) else None,
        "verdict": pr.risk_assessment.verdict.value,
        "score": pr.risk_assessment.score,
        "clients": sorted(pr.plugin.targets),
        "change": pr.change,
        "reason": headline(pr),
        "advice": advice(pr.risk_assessment.verdict),
        "can_do": can_do,
        "hosts": hosts[:MAX_HOSTS],
        "problems": [_problem(p) for p in main[:MAX_PROBLEMS]],
        "more_problems": max(0, len(main) - MAX_PROBLEMS),
        "minor": [p.rule_id for p in minor],
        "complete": pr.analysis_completeness.complete,
        "links": {verdict: len(names) for verdict, names in followed(pr)},
        "not_checked": {label: len(names) for label, names in limits(pr)},
    }


def error_view(message: str) -> str:
    """An error of ours, which may name a file or repeat what a server said."""
    text = clean(message, 200).replace("\n", " ")
    words = {w.lower() for w in _WORD.findall(text)}
    return "The scan reported a problem it does not repeat here." if words & _ORDERS else text


def report_view(report: Report) -> dict[str, Any]:
    """The same as data: what the MCP server returns."""
    plugins = [plugin_view(pr) for pr in by_risk(report)]
    safe = not report.errors and all(p["verdict"] == Verdict.SAFE.value for p in plugins)
    return {
        "safe_to_install": safe,
        "plugins": plugins,
        "errors": [error_view(e) for e in report.errors],
        "note": LEFT_OUT,
    }


def _text(p: dict[str, Any]) -> list[str]:
    version = f" {p['version']}" if p["version"] else ""
    change = f" ({p['change']})" if p["change"] else ""
    out = [
        f"{p['verdict']}: {p['name']}{version}{change}, risk {p['score']}/100, "
        f"for {', '.join(p['clients'])}",
        f"{p['reason']} {p['advice']}",
    ]
    if not p["complete"]:
        out.append("Part of it could not be read.")
    if p["can_do"]:
        out.append("What it can do: " + ", ".join(f"{k} ({n})" for k, n in p["can_do"].items()))
    if p["hosts"]:
        out.append("Servers: " + ", ".join(p["hosts"]))
    if p["links"]:
        scanned = ", ".join(f"{k} ({n})" for k, n in p["links"].items())
        out.append(f"Links it tells the agent to use, scanned too: {scanned}")
    if p["not_checked"]:
        outside = ", ".join(f"{k} ({n})" for k, n in p["not_checked"].items())
        out.append(f"Not checked, because it is outside the plugin's files: {outside}")
    for i, x in enumerate(p["problems"], 1):
        more = f" and {x['more_places']} more" if x["more_places"] else ""
        out += [
            f"{i}. {x['severity'].upper()} {x['title']} ({x['rule_id']})",
            f"   where: {', '.join(x['places']) or 'the whole plugin'}{more}",
            f"   why: {x['why']}",
            f"   fix: {x['fix']}",
        ]
    if p["more_problems"]:
        out.append(f"And {p['more_problems']} more serious problems.")
    if p["minor"]:
        out.append(f"Minor points: {', '.join(p['minor'])}")
    return out


def to_agent(report: Report, gates: Gates | None = None) -> str:
    view = report_view(report)
    loud = [p for p in view["plugins"] if p["verdict"] != Verdict.SAFE.value or p["problems"]]
    quiet = [p for p in view["plugins"] if p not in loud]
    blocks: list[str] = []
    if len(view["plugins"]) > 1:
        blocks.append(tally(report))
        blocks += ["\n".join(_text(p)) for p in loud]
        if quiet:
            blocks.append("SAFE: " + ", ".join(p["name"] for p in quiet))
    else:
        blocks += ["\n".join(_text(p)) for p in view["plugins"]]
    blocks += [f"Note: {e}" for e in view["errors"]]
    if not blocks:
        return "No plugins found, so nothing was checked.\n"
    if gates is not None and report.plugins:
        failed = any(failure(pr, gates) for pr in report.plugins)
        blocks.append("Check failed (exit 1)." if failed else "Check passed (exit 0).")
    return "\n\n".join([*blocks, LEFT_OUT]) + "\n"
