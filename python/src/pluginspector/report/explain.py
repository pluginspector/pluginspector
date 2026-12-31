"""What a person needs first: the main reason, each problem once, why it matters, how to fix it.

Shared by the reports people read (terminal, Markdown, HTML). It only selects and groups; the
strings that come from the plugin are still untrusted, and each report cleans them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import cache

from pluginspector.analyzers.files import COMPILED, PACKED
from pluginspector.analyzers.manifest import MISSING_FILES, UNKNOWN_FORMAT
from pluginspector.follow import LINK_NOT_FOLLOWED
from pluginspector.models import CapabilityCard, Finding, PluginReport, Report, Severity, Verdict
from pluginspector.rules.registry import Rule, load_rules

RULE_PAGE = "https://github.com/pluginspector/pluginspector/blob/main/docs/rules/{}.md"

_CARD_LABELS = (
    ("runs_automatically", "runs by itself"),
    ("launches_processes", "also starts"),
    ("launches_optional", "starts if used"),
    ("connects_by_default", "can connect by itself"),
    ("connects_optional", "can connect if used"),
    ("reads_credentials", "reads secrets"),
    ("writes_outside_project", "writes outside the project"),
    ("unpinned_sources", "not pinned"),
)


def abilities(card: CapabilityCard) -> list[tuple[str, list[str]]]:
    """What the plugin can do, only what there is of it, each thing once."""
    auto = " ".join(card.runs_automatically)
    out = []
    for name, label in _CARD_LABELS:
        items: list[str] = getattr(card, name)
        if name == "launches_processes":  # what runs by itself already names its command
            items = [i for i in items if i not in auto and i not in card.launches_optional]
        if items:
            out.append((label, items))
    split_up = card.connects_by_default or card.connects_optional or card.names_hosts
    if card.network and not split_up:  # a report from before 1.4
        out.append(("connects to or names", card.network))
    return out


_LIMITS = (
    ("package", "code it downloads"),
    ("program", "programs it needs"),
    ("server", "remote servers"),
    ("address", "unknown address in"),
    ("link", "links it follows"),
)
LIMITS = (
    "A scan reads files and runs nothing. Finding nothing in them is not a certificate of safety."
)


def limits(pr: PluginReport) -> list[tuple[str, list[str]]]:
    """What the plugin uses that this scan could not judge."""
    return [
        (label, names)
        for kind, label in _LIMITS
        if (names := [n.name for n in pr.not_checked if n.kind == kind])
    ]


def followed(pr: PluginReport) -> list[tuple[str, list[str]]]:
    """What the scanned links lead to, the worst first: (verdict, addresses)."""
    rows: list[tuple[str, list[str]]] = []
    for verdict in (Verdict.DO_NOT_INSTALL, Verdict.CAUTION, Verdict.SAFE, None):
        items = []
        for x in pr.followed_links:
            if x.verdict is not verdict:
                continue
            why = f": {short_title(x.problems[0])}" if x.problems else ""
            items.append(f"{x.address}{why}")
        if items:
            rows.append((verdict.value if verdict else "could not be opened", items))
    return rows


@cache
def _rules() -> dict[str, Rule]:
    return load_rules()


def short_title(title: str) -> str:
    """A rule's title without its examples: "Downloads and runs code (curl | sh)"."""
    short = re.split(r" \(|, e\.g\.", title, maxsplit=1)[0]
    return short.replace("`", "").strip() or title


def detail(f: Finding) -> str:
    """What was found: the message without the title it usually starts with."""
    prefix = f"{f.title}: "
    if f.message.startswith(prefix):
        return f.message[len(prefix) :]
    if f.message.startswith(f"{f.title} ("):  # prose rules: "title (skill.body)"
        return ""
    return "" if f.message == f.title else f.message


def found(f: Finding) -> str:
    """The detail and the plugin's own words, unless the detail already quotes them."""
    said, proof = detail(f), f.evidence or ""
    if not proof or all(word in said for word in proof.split() if len(word) > 1):
        return said
    if said.lower() in short_title(f.title).lower():  # "downloads and runs code", once more
        return proof
    return f"{said}: {proof}"


def place(f: Finding) -> str:
    if f.location is None:
        return ""
    line = f":{f.location.start_line}" if f.location.start_line else ""
    return f.location.path + line


@dataclass
class Problem:
    """Every finding of one rule, with the advice that goes for all of them."""

    rule_id: str
    title: str
    severity: Severity
    findings: list[Finding]
    why: str = ""
    fix: str = ""
    # Other rules that only match in the same places: a second name for the same thing.
    also: list[Problem] = field(default_factory=list)

    @property
    def places(self) -> list[str]:
        return list(dict.fromkeys(p for p in map(place, self.findings) if p))


def live(pr: PluginReport) -> list[Finding]:
    """The findings that count: neither inert nor accepted."""
    return [f for f in pr.findings if not f.inert and f.baseline is None]


def _problems(findings: list[Finding]) -> list[Problem]:
    groups: dict[str, list[Finding]] = {}
    # For one thing two rules name, "Hook downloads and runs code" says more than the CA rule.
    order = sorted(
        findings, key=lambda f: (-f.severity.rank, -f.confidence, f.rule_id.startswith("CA"))
    )
    for f in order:
        groups.setdefault(f.rule_id, []).append(f)
    out: list[Problem] = []
    for rule_id, found in groups.items():
        rule = _rules().get(rule_id)
        found.sort(key=lambda f: (-f.severity.rank, place(f), f.message))
        p = Problem(rule_id, short_title(found[0].title), found[0].severity, found)
        if rule is not None:
            p.why, p.fix = rule.rationale.strip(), rule.remediation.strip()
        spots = {f.component_id for f in found}
        twin = next(
            (o for o in out if None not in spots and spots <= {f.component_id for f in o.findings}
             and {f.evidence for f in found} <= {f.evidence for f in o.findings}
             and None not in {f.evidence for f in found}),
            None,
        )  # fmt: skip
        if twin is not None:
            twin.also.append(p)
        else:
            out.append(p)
    return out


def split(pr: PluginReport) -> tuple[list[Problem], list[Problem]]:
    """(to explain in full, to list in short): high and critical ones, or what makes a CAUTION."""
    problems = _problems(live(pr))
    floor = Severity.HIGH.rank
    if pr.risk_assessment.verdict is not Verdict.SAFE and not any(
        p.severity.rank >= floor for p in problems
    ):
        floor = Severity.MEDIUM.rank
    return (
        [p for p in problems if p.severity.rank >= floor],
        [p for p in problems if p.severity.rank < floor],
    )


def _unread(pr: PluginReport) -> str:
    reasons = {i.reason for i in pr.analysis_completeness.issues}
    if "source_not_fetched" in reasons:
        return "Its files were not fetched"
    if UNKNOWN_FORMAT in reasons:
        return "It uses a newer plugin format than this version of PluginSpector knows"
    if LINK_NOT_FOLLOWED in reasons:
        return "It links to something that could not be opened"
    if MISSING_FILES in reasons:
        return "It names files that are not here"
    if COMPILED in reasons:
        return "It ships compiled code that nobody can read"
    if PACKED in reasons:
        return "It ships an archive with programs in it that was not opened"
    return "Part of it could not be read"


def nothing_found(pr: PluginReport) -> str:
    """For an empty capability card: never more than what was really looked at."""
    done = pr.analysis_completeness
    if done.complete and any(n.kind == "address" for n in pr.not_checked):
        return "It runs nothing by itself and reads no secrets. Its code can use the network."
    if done.complete:
        return "It runs nothing by itself, contacts no server and reads no secrets."
    if done.coverage == 0:
        return "What it can do is not known: none of its files were read."
    return "What was read runs nothing by itself, contacts no server and reads no secrets."


def headline(pr: PluginReport) -> str:
    """The verdict's reason in one sentence, in our own words only."""
    main, minor = split(pr)
    if pr.risk_assessment.verdict is Verdict.SAFE:
        if main:
            return f"Nothing decisive, but look at this: {_lower(main[0].title)}."
        return "Nothing dangerous found."
    if main:
        more = len(main) - 1
        rest = f", and {more} more problem{'s' if more != 1 else ''}" if more else ""
        return f"{main[0].title}{rest}."
    if not pr.analysis_completeness.complete:
        return f"{_unread(pr)}, so nobody can call it safe."
    return "Several small warnings add up." if minor else "See the reasons below."


def _lower(title: str) -> str:
    """Sentence case after a colon, leaving names such as MCP or URL alone."""
    return title[:1].lower() + title[1:] if title[1:2].islower() else title


def advice(verdict: Verdict) -> str:
    return {
        Verdict.SAFE: "OK to install, as far as a scan can tell.",
        Verdict.CAUTION: "Read the problems below before you install it.",
        Verdict.DO_NOT_INSTALL: "Do not install it.",
    }[verdict]


def by_risk(report: Report) -> list[PluginReport]:
    """Worst first."""
    rank = {Verdict.DO_NOT_INSTALL: 0, Verdict.CAUTION: 1, Verdict.SAFE: 2}
    return sorted(
        report.plugins,
        key=lambda pr: (rank[pr.risk_assessment.verdict], -pr.risk_assessment.score),
    )


def tally(report: Report) -> str:
    """ "4 plugins: 1 DO NOT INSTALL, 3 SAFE"."""
    n = len(report.plugins)
    parts = [
        f"{count} {v.value}"
        for v in (Verdict.DO_NOT_INSTALL, Verdict.CAUTION, Verdict.SAFE)
        if (count := sum(pr.risk_assessment.verdict is v for pr in report.plugins))
    ]
    return f"{n} plugin{'s' if n != 1 else ''}: {', '.join(parts)}" if n else "no plugins"
