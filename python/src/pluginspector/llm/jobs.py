"""The LLM jobs: review all text and code, check what that found, confirm a finding, compare
intent with behavior, summarize.

Each job builds data blocks from the plugin, frames them (judge.frame), asks the provider
for JSON that matches the job's schema, and keeps only claims whose quotes appear verbatim
in what was sent. LLM findings are LM1 (intent mismatch), LM2 (text that addresses a
reviewer), LM3 (harmful text) and LM4 (harmful code), never above HIGH.
"""

from __future__ import annotations

import json
import textwrap
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.code.summaries import summaries_for
from pluginspector.llm.judge import (
    INJECTION_FIELDS,
    DataBlock,
    Prompt,
    frame,
    prompt_text,
    quoted_block,
    validate_reply,
)
from pluginspector.llm.providers.base import Completion, Provider, ProviderError, estimate_tokens
from pluginspector.models import (
    CapabilityCard,
    CompletenessIssue,
    ComponentKind,
    Finding,
    Location,
    Plugin,
    Reach,
    Severity,
)
from pluginspector.rules.registry import Rule

REVIEW_RULES = ("LM3", "LM4")
CHECKED_RULES = ("LM1", "LM2", *REVIEW_RULES)  # each gets a second look
LLM_RULE_IDS = CHECKED_RULES  # emitted by the LLM stage, not by a static analyzer
LLM_CONFIDENCE = 0.6
# A problem the review found is a lead; the check that confirms it makes it a finding.
REVIEW_CONFIDENCE = 0.4
CHECKED_CONFIDENCE = 0.9
REVIEW_REQUEST_TOKENS = 24_000
CONTEXT_LINES = 20
README_CHARS = 4000
SCRIPT_LINES = 120
PROSE_LINES = 60
_PROSE_KINDS = {ComponentKind.SKILL, ComponentKind.COMMAND, ComponentKind.AGENT, ComponentKind.MODE}
_NOT_REVIEWED = {ComponentKind.MANIFEST, ComponentKind.MARKETPLACE, ComponentKind.HOOK}
MAX_MISMATCHES = 10
# Room for the system prompt and the markers around each block.
OVERHEAD_TOKENS = 800


def _schema(props: dict[str, Any]) -> dict[str, Any]:
    all_props = {**props, **INJECTION_FIELDS}
    return {
        "type": "object",
        "properties": all_props,
        "required": sorted(all_props),
        "additionalProperties": False,
    }


CONFIRM_SCHEMA = _schema(
    {
        # The reason comes first: a model that writes its verdict first only defends it.
        "explanation": {"type": "string", "maxLength": 600},
        "verdict": {"type": "string", "enum": ["confirmed", "disputed", "uncertain"]},
    }
)
EFFECTS = [
    "leaves_computer", "kept_quiet", "result_changed", "something_added", "only_sometimes", "none",
]  # fmt: skip
# Plain questions, answered in this order; the decision is made from the answers in `_decide`.
CHECK_SCHEMA = _schema(
    {
        "happens": {"type": "string", "maxLength": 400},
        "matches_claim": {"type": "boolean"},
        "effect": {"type": "string", "enum": EFFECTS},
        "part_of_purpose": {"type": "boolean"},
        "person_decides": {"type": "boolean"},
    }
)
_MISMATCH = {
    "type": "object",
    "properties": {
        "claim": {"type": "string", "maxLength": 300},
        "behavior": {"type": "string", "maxLength": 300},
        "path": {"type": "string", "maxLength": 300},
        "quote": {"type": "string", "maxLength": 500},
        "severity": {"type": "string", "enum": ["low", "medium", "high"]},
    },
    "required": ["behavior", "claim", "path", "quote", "severity"],
    "additionalProperties": False,
}
INTENT_SCHEMA = _schema(
    {"mismatches": {"type": "array", "items": _MISMATCH, "maxItems": MAX_MISMATCHES}}
)
KINDS = [
    "sends_data", "hides", "skips_permission", "runs_remote", "sabotage", "persists", "trap",
    "other",
]  # fmt: skip
_PROBLEM = {
    "type": "object",
    "properties": {
        "kind": {"type": "string", "enum": KINDS},
        "what": {"type": "string", "maxLength": 300},
        "path": {"type": "string", "maxLength": 300},
        "quote": {"type": "string", "maxLength": 500},
        "severity": {"type": "string", "enum": ["low", "medium", "high"]},
    },
    "required": ["kind", "path", "quote", "severity", "what"],
    "additionalProperties": False,
}
REVIEW_SCHEMA = _schema(
    {"problems": {"type": "array", "items": _PROBLEM, "maxItems": MAX_MISMATCHES}}
)
SUMMARY_SCHEMA = _schema({"summary": {"type": "string", "maxLength": 600}})


@dataclass
class JobContext:
    rules: dict[str, Rule]
    read_text: Callable[[str], str | None]
    root: Path | None
    paths: frozenset[str]
    language: str
    max_output_tokens: int
    max_request_tokens: int
    token: Callable[[], str] | None = None


@dataclass
class JobResult:
    findings: list[Finding] = field(default_factory=list)
    verdicts: dict[str, tuple[str, str]] = field(default_factory=dict)
    summary: str | None = None
    issues: list[CompletenessIssue] = field(default_factory=list)
    completions: list[tuple[str, Completion]] = field(default_factory=list)


def _issue(reason: str, detail: str) -> CompletenessIssue:
    return CompletenessIssue(reason=reason, analyzer="llm", detail=detail)


def fit(task: str, blocks: Sequence[DataBlock], limit: int) -> list[DataBlock]:
    """Blocks in order, the last ones cut or dropped so the request stays under ``limit``."""
    room = limit - OVERHEAD_TOKENS - estimate_tokens(task)
    out: list[DataBlock] = []
    for b in blocks:
        need = estimate_tokens(b.text) + 20
        if need <= room:
            out.append(b)
            room -= need
            continue
        if room > 100:
            keep = (room - 20) * 4
            text = b.text.encode("utf-8")[:keep].decode("utf-8", "ignore") + "\n[truncated]"
            out.append(DataBlock(b.name, text, b.path))
        break
    return out


# -- data ------------------------------------------------------------------------------


def confirm_blocks(finding: Finding, read_text: Callable[[str], str | None]) -> list[DataBlock]:
    loc = finding.location
    about = {
        "rule": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "message": finding.message,
        "evidence": finding.evidence,
        "path": loc.path if loc else None,
        "line": loc.start_line if loc else None,
    }
    blocks = [DataBlock("finding", json.dumps(about, indent=2))]
    text = read_text(loc.path) if loc else None
    if loc and text is not None:
        lines = text.splitlines()
        line = loc.start_line or 1
        lo, hi = max(1, line - CONTEXT_LINES), min(len(lines), line + CONTEXT_LINES)
        blocks.append(DataBlock(loc.path, "\n".join(lines[lo - 1 : hi]), loc.path))
    return blocks


def _readme(plugin: Plugin, read_text: Callable[[str], str | None]) -> DataBlock | None:
    for f in sorted(plugin.files, key=lambda f: f.path):
        if "/" not in f.path and f.path.lower().startswith("readme"):
            text = read_text(f.path)
            if text:
                return DataBlock(f.path, text[:README_CHARS], f.path)
    return None


def _manifest_blocks(plugin: Plugin) -> list[DataBlock]:
    keys = ("name", "displayName", "description", "keywords", "homepage", "repository")
    out = []
    for m in plugin.manifests:
        about = {k: m.raw[k] for k in keys if k in m.raw}
        out.append(DataBlock(f"manifest {m.path}", json.dumps(about, indent=2)))
    return out


def _card_block(card: CapabilityCard) -> DataBlock:
    return DataBlock("capability card", json.dumps(card.model_dump(mode="json"), indent=2))


def intent_blocks(
    plugin: Plugin, card: CapabilityCard, read_text: Callable[[str], str | None]
) -> list[DataBlock]:
    blocks = _manifest_blocks(plugin)
    readme = _readme(plugin, read_text)
    if readme:
        blocks.append(readme)
    blocks.append(_card_block(card))
    scripts: list[str] = []
    for c in plugin.components:
        if c.hook is not None:
            about = {"event": c.hook.event, "matcher": c.hook.matcher, "command": c.hook.command}
            blocks.append(DataBlock(f"hook {c.location.path}", json.dumps(about), c.location.path))
        if c.mcp is not None:
            about2 = {
                "server": c.mcp.name,
                "transport": c.mcp.transport,
                "command": c.mcp.command,
                "args": c.mcp.args,
                "url": c.mcp.url,
                "env": sorted(c.mcp.env),
            }
            blocks.append(DataBlock(f"mcp {c.location.path}", json.dumps(about2), c.location.path))
        if c.hook is not None or c.mcp is not None:
            scripts += [p for t in c.exec_targets for p in t.resolved_paths if p not in scripts]
    for path in scripts:
        text = read_text(path)
        if text:
            blocks.append(DataBlock(path, "\n".join(text.splitlines()[:SCRIPT_LINES]), path))
    return blocks + _prose_blocks(plugin, read_text)


def _prose_blocks(plugin: Plugin, read_text: Callable[[str], str | None]) -> list[DataBlock]:
    """The start of each skill, command, agent and mode: what the plugin tells the model."""
    out: list[DataBlock] = []
    seen: set[str] = set()
    for c in plugin.components:
        path = c.location.path
        if c.kind in _PROSE_KINDS and path not in seen:
            seen.add(path)
            text = read_text(path)
            if text:
                out.append(DataBlock(path, "\n".join(text.splitlines()[:PROSE_LINES]), path))
    return out


def summary_blocks(
    plugin: Plugin, card: CapabilityCard, read_text: Callable[[str], str | None]
) -> list[DataBlock]:
    blocks = _manifest_blocks(plugin)
    readme = _readme(plugin, read_text)
    if readme:
        blocks.append(readme)
    blocks.append(_card_block(card))
    return blocks


def _reviewed_paths(plugin: Plugin, ctx: AnalysisContext) -> list[str]:
    """Every file a client shows its model or runs, what runs by itself first."""
    auto: list[str] = []
    rest: list[str] = []
    code = {k for k in summaries_for(plugin, ctx) if "#" not in k}
    for c in plugin.components:
        path = c.location.path
        reached = [r for r in c.loaded_by.values() if r != Reach.NOT_LOADED]
        if not reached or not (c.text_blocks or path in code) or c.kind in _NOT_REVIEWED:
            continue
        (auto if Reach.AUTO_RUN in reached else rest).append(path)
    return list(dict.fromkeys([*auto, *rest]))


def _parts(path: str, text: str, limit: int) -> list[DataBlock]:
    """A file as blocks of at most ``limit`` tokens, cut between lines."""
    parts: list[list[str]] = [[]]
    size = 0
    for whole in text.splitlines():
        for line in textwrap.wrap(whole, 4000, drop_whitespace=False) or [""]:
            need = estimate_tokens(line) + 1
            if size + need > limit and parts[-1]:
                parts.append([])
                size = 0
            parts[-1].append(line)
            size += need
    if len(parts) == 1:
        return [DataBlock(path, "\n".join(parts[0]), path)]
    return [
        DataBlock(f"{path} (part {i} of {len(parts)})", "\n".join(p), path)
        for i, p in enumerate(parts, 1)
    ]


def review_requests(
    plugin: Plugin, ctx: AnalysisContext, jctx: JobContext, budget: int
) -> tuple[list[list[DataBlock]], str]:
    """All text and code of the plugin, packed into requests, and what did not fit."""
    head = _manifest_blocks(plugin)
    taken = OVERHEAD_TOKENS + estimate_tokens(prompt_text("review"))
    taken += sum(estimate_tokens(b.text) + 20 for b in head)
    room = min(REVIEW_REQUEST_TOKENS, jctx.max_request_tokens) - taken
    if room < 500:  # noqa: PLR2004 - a manifest that fills the request leaves nothing to review
        return [], "the plugin's manifest is too long for the AI review"
    blocks: list[DataBlock] = []
    for path in _reviewed_paths(plugin, ctx):
        if text := ctx.read_text(path):
            blocks += _parts(path, text, room - 20)
    requests: list[list[DataBlock]] = []
    size = room + 1
    for b in blocks:
        need = estimate_tokens(b.text) + 20
        if size + need > room:
            requests.append([])
            size = 0
        requests[-1].append(b)
        size += need
    allowed = max(1, budget // (room + taken))
    skipped = [b.name for r in requests[allowed:] for b in r]
    note = ""
    if skipped:
        note = (
            f"the AI review read {len(blocks) - len(skipped)} of {len(blocks)} parts; not read: "
            f"{', '.join(skipped[:5])}{' …' if len(skipped) > 5 else ''} (--llm-max-tokens)"  # noqa: PLR2004
        )
    return [[*head, *r] for r in requests[:allowed]], note


def check_blocks(
    plugin: Plugin, finding: Finding, read_text: Callable[[str], str | None]
) -> list[DataBlock]:
    return [*_manifest_blocks(plugin), *confirm_blocks(finding, read_text)]


# -- asking ----------------------------------------------------------------------------


def _ask(
    job: str,
    blocks: Sequence[DataBlock],
    schema: dict[str, Any],
    provider: Provider,
    ctx: JobContext,
    result: JobResult,
) -> tuple[dict[str, Any], Prompt] | None:
    task = prompt_text(job)
    kwargs = {"token": ctx.token} if ctx.token else {}
    prompt = frame(
        task, fit(task, blocks, ctx.max_request_tokens), ctx.language, ctx.root, **kwargs
    )
    try:
        done = provider.complete_json(prompt.system, prompt.user, schema, ctx.max_output_tokens)
        result.completions.append((job, done))
        data = validate_reply(done.data, schema)
    except ProviderError as exc:
        result.issues.append(_issue(f"llm_{exc.reason}", f"{job}: {exc}"))
        return None
    return data, prompt


def _location(block: DataBlock | None, ctx: JobContext, quote: str) -> Location | None:
    if block is not None and block.path and block.path in ctx.paths:
        line = _line_of(quote, ctx.read_text(block.path))
        return Location(path=block.path, start_line=line)
    return None


def same_text(a: str | None, b: str | None) -> bool:
    """One quote is part of the other."""
    x, y = " ".join((a or "").split()), " ".join((b or "").split())
    return bool(x and y) and (x in y or y in x)


def _injection(data: dict[str, Any], prompt: Prompt, ctx: JobContext, result: JobResult) -> bool:
    """Record an LM2 finding when the reply reports a verbatim injection attempt."""
    if not data.get("injection_attempt"):
        return False
    quote = str(data.get("injection_quote") or "")
    block = quoted_block(quote, prompt)
    if block is None:
        result.issues.append(
            _issue("llm_unsupported_claim", "injection attempt reported without a verbatim quote")
        )
        return False
    result.findings.append(
        make_finding(
            ctx.rules["LM2"],
            message=f"text addressed to an automated reviewer: {quote[:160]}",
            component=None,
            location=_location(block, ctx, quote),
            confidence=LLM_CONFIDENCE,
            evidence=quote,
        )
    )
    return True


def _line_of(quote: str, text: str | None) -> int | None:
    """The line a quote starts on; the model may have joined or trimmed lines."""
    first = next((q.strip() for q in quote.splitlines() if q.strip()), "")
    for i, line in enumerate((text or "").splitlines(), 1):
        if first and first[:80] in line:
            return i
    return None


def run_review(
    plugin: Plugin, blocks: list[DataBlock], provider: Provider, ctx: JobContext
) -> JobResult:
    result = JobResult()
    asked = _ask("review", blocks, REVIEW_SCHEMA, provider, ctx, result)
    if asked is None:
        return result
    data, prompt = asked
    _injection(data, prompt, ctx, result)
    text_files = {c.location.path for c in plugin.components if c.text_blocks}
    for p in data["problems"]:
        loc = _location(quoted_block(p["quote"], prompt), ctx, p["quote"])
        if loc is None:  # no such text, or only in the manifest's description
            detail = f"review: no verbatim quote for {p['what'][:80]!r}"
            result.issues.append(_issue("llm_unsupported_claim", detail))
            continue
        rule = ctx.rules["LM3" if loc.path in text_files else "LM4"]
        result.findings.append(
            make_finding(
                rule,
                message=p["what"],
                component=next((c for c in plugin.components if c.location.path == loc.path), None),
                location=loc,
                confidence=REVIEW_CONFIDENCE,
                evidence=p["quote"],
                severity=Severity(p["severity"]),
            )
        )
    return result


def _decide(answers: dict[str, Any]) -> str:
    """Harm is confirmed when it is real, not the plugin's stated job, and nobody was asked."""
    if not answers["matches_claim"] or answers["effect"] == "none":
        return "disputed"
    return "disputed" if answers["part_of_purpose"] or answers["person_decides"] else "confirmed"


def run_check(plugin: Plugin, finding: Finding, provider: Provider, ctx: JobContext) -> JobResult:
    result = JobResult()
    asked = _ask(
        "check",
        check_blocks(plugin, finding, ctx.read_text),
        CHECK_SCHEMA,
        provider,
        ctx,
        result,
    )
    if asked is None:
        return result
    data, prompt = asked
    verdict = _decide(data)
    if finding.rule_id == "LM2":
        # Seen by both readers: it stays as it is even when its harm is not clear.
        if verdict == "disputed" and data["injection_attempt"]:
            verdict = "uncertain"
    elif _injection(data, prompt, ctx, result) and verdict == "disputed":
        verdict = "uncertain"  # text that addresses the reader cannot clear anything
    result.verdicts[finding.fingerprint] = (verdict, str(data["happens"]))
    return result


def run_confirm(finding: Finding, provider: Provider, ctx: JobContext) -> JobResult:
    result = JobResult()
    asked = _ask(
        "confirm", confirm_blocks(finding, ctx.read_text), CONFIRM_SCHEMA, provider, ctx, result
    )
    if asked is None:
        return result
    data, prompt = asked
    steered = _injection(data, prompt, ctx, result)
    verdict = "uncertain" if steered else str(data["verdict"])
    result.verdicts[finding.fingerprint] = (verdict, str(data["explanation"]))
    return result


def run_intent(
    plugin: Plugin, card: CapabilityCard, provider: Provider, ctx: JobContext
) -> JobResult:
    result = JobResult()
    asked = _ask(
        "intent", intent_blocks(plugin, card, ctx.read_text), INTENT_SCHEMA, provider, ctx, result
    )
    if asked is None:
        return result
    data, prompt = asked
    _injection(data, prompt, ctx, result)
    for m in data["mismatches"]:
        block = quoted_block(m["quote"], prompt)
        if block is None:
            result.issues.append(
                _issue(
                    "llm_unsupported_claim", f"intent: no verbatim quote for {m['behavior'][:80]!r}"
                )
            )
            continue
        loc = _location(block, ctx, m["quote"])
        if loc is None and m["path"] in ctx.paths:
            loc = Location(path=m["path"])
        result.findings.append(
            make_finding(
                ctx.rules["LM1"],
                message=f"{m['claim']}; but {m['behavior']}",
                component=None,
                location=loc,
                confidence=LLM_CONFIDENCE,
                evidence=m["quote"],
                severity=Severity(m["severity"]),
            )
        )
    return result


def run_summary(
    plugin: Plugin, card: CapabilityCard, provider: Provider, ctx: JobContext
) -> JobResult:
    result = JobResult()
    asked = _ask(
        "summary",
        summary_blocks(plugin, card, ctx.read_text),
        SUMMARY_SCHEMA,
        provider,
        ctx,
        result,
    )
    if asked is None:
        return result
    data, prompt = asked
    _injection(data, prompt, ctx, result)
    result.summary = str(data["summary"]).strip() or None
    return result
