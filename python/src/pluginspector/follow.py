"""``--follow-links``: scan what a plugin tells the agent to use, and judge the plugin by it."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field

from pluginspector.analyzers.base import make_finding
from pluginspector.ingest.errors import IngestError
from pluginspector.ingest.links import SoftwareProject
from pluginspector.models import (
    CompletenessIssue,
    Component,
    Finding,
    FollowedLink,
    PluginReport,
    Severity,
    Verdict,
)
from pluginspector.reach.links import Link
from pluginspector.rules.registry import Rule

LINK_NOT_FOLLOWED = "link_not_followed"
LINK_RULE_IDS = ("LK1",)
MAX_LINKS = 10  # for one plugin, with the links behind its links
MAX_DEPTH = 2
MAX_PROBLEMS = 3


@dataclass
class Result:
    links: list[FollowedLink] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    issues: list[CompletenessIssue] = field(default_factory=list)
    not_opened: list[str] = field(default_factory=list)  # links behind the links, only named


Scan = Callable[[Link], tuple[list[PluginReport], list[Link]]]
_RANK = {Verdict.SAFE: 0, Verdict.CAUTION: 1, Verdict.DO_NOT_INSTALL: 2}


def _worst(reports: list[PluginReport]) -> PluginReport:
    return max(reports, key=lambda r: (_RANK[r.risk_assessment.verdict], r.risk_assessment.score))


def _problems(report: PluginReport) -> list[str]:
    serious = [f for f in report.findings if not f.inert and f.severity.rank >= Severity.HIGH.rank]
    serious.sort(key=lambda f: (-f.severity.rank, -f.confidence))
    return list(dict.fromkeys(f.title for f in serious))[:MAX_PROBLEMS]


def _severity(link: Link, verdict: Verdict) -> Severity:
    # One file is what the agent will read or run, so the plugin is no better than the file.
    # Of a repository it may use only a part.
    if link.kind == "file":
        return Severity.CRITICAL if verdict is Verdict.DO_NOT_INSTALL else Severity.HIGH
    return Severity.HIGH if verdict is Verdict.DO_NOT_INSTALL else Severity.MEDIUM


def follow(links: list[tuple[Link, Component]], scan: Scan, rules: dict[str, Rule]) -> Result:
    result = Result()
    out, findings, issues = result.links, result.findings, result.issues
    queue: deque[tuple[Link, Component, int, str | None]] = deque((x, c, 1, None) for x, c in links)
    seen = {x.address.lower() for x, _ in links}
    left_out = tried = 0
    while queue:
        link, component, depth, parent = queue.popleft()
        if tried >= MAX_LINKS:
            left_out += 1
            continue
        tried += 1
        item = FollowedLink(address=link.address, kind=link.kind, linked_from=parent)
        out.append(item)
        try:
            reports, inner = scan(link)
        except SoftwareProject:
            out.remove(item)
            result.not_opened.append(f"{link.address} (a software project, not a plugin or skill)")
            continue
        except IngestError as exc:
            item.error = str(exc)[:200]
            issues.append(
                CompletenessIssue(
                    reason=LINK_NOT_FOLLOWED,
                    path=component.location.path,
                    analyzer="links",
                    detail=f"{link.address} could not be opened: {item.error}",
                )
            )
            continue
        worst = _worst(reports)
        item.verdict = worst.risk_assessment.verdict
        item.score = worst.risk_assessment.score
        item.problems = _problems(worst)
        if item.verdict is not Verdict.SAFE:
            rule = rules["LK1"]
            why = f": {item.problems[0]}" if item.problems else ""
            findings.append(
                make_finding(
                    rule,
                    message=f"{rule.title}: {link.address} is {item.verdict.value}{why}",
                    component=component,
                    location=component.location,
                    evidence=link.address,
                    confidence=0.9,
                    severity=_severity(link, item.verdict),
                )
            )
        for x in inner:
            key = x.address.lower()
            if key in seen:
                continue
            seen.add(key)
            # Of a repository the agent may use only a part: its links are named, not followed.
            if depth < MAX_DEPTH and link.kind == "file":
                queue.append((x, component, depth + 1, link.address))
            else:
                result.not_opened.append(x.address)
    if left_out:
        issues.append(
            CompletenessIssue(
                reason=LINK_NOT_FOLLOWED,
                analyzer="links",
                detail=f"{left_out} more links were not opened (at most {MAX_LINKS})",
            )
        )
    return result
