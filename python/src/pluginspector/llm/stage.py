"""Run the LLM jobs for each plugin of a scan, inside one shared budget.

Order per plugin: review (all text and code, in as many requests as the budget allows), a check
of each problem it found, intent, then confirm for non-critical findings (most severe first),
then summary. Provider problems become ``llm_*`` issues on the plugin's LLM report; the static
result always stands. Every request is metered: tokens, bytes, a SHA-256 of what was sent
and, with ``--llm-log``, the request itself.
"""

from __future__ import annotations

import json
import os
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Literal, get_args

from pluginspector.analyzers.context import AnalysisContext
from pluginspector.llm.config import LlmOptions
from pluginspector.llm.jobs import (
    CHECKED_CONFIDENCE,
    CHECKED_RULES,
    REVIEW_RULES,
    JobContext,
    JobResult,
    review_requests,
    run_check,
    run_confirm,
    run_intent,
    run_review,
    run_summary,
    same_text,
)
from pluginspector.llm.providers.base import (
    Completion,
    Provider,
    ProviderError,
    digest,
    estimate_tokens,
    make_provider,
)
from pluginspector.models import (
    CapabilityCard,
    CompletenessIssue,
    Finding,
    LlmCall,
    LlmUsage,
    Plugin,
    Severity,
)
from pluginspector.rules.registry import Rule

CONFIRMED_TAG = "llm-confirmed"
UNCONFIRMED_TAG = "llm-unconfirmed"
CONFIRM_BOOST = 0.2
MAX_OUTPUT_PER_REQUEST = 2000
REVIEW_SHARE = 0.6  # of the input budget: the rest is for the other jobs
STOP_AFTER = 3  # outages or auth failures in a row
_SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]


class _Exhausted(Exception):
    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason


@dataclass
class LlmOutcome:
    findings: list[Finding]
    summary: str | None
    confirmed: int
    disputed: int
    usage: LlmUsage
    issues: list[CompletenessIssue] = field(default_factory=list)
    explanations: dict[str, str] = field(default_factory=dict)


def _issue(reason: str, detail: str) -> CompletenessIssue:
    return CompletenessIssue(reason=reason, analyzer="llm", detail=detail)


JobName = Literal["review", "check", "confirm", "intent", "summary"]
_JOBS: tuple[JobName, ...] = get_args(JobName)


def _job_of(user: str) -> JobName:
    job = user.split("\n", 1)[0].removeprefix("Job: ").strip()
    return next((j for j in _JOBS if j == job), "confirm")


def _claim(f: Finding) -> tuple[str, str]:
    return f.rule_id, f.evidence or f.fingerprint


def _repeats(f: Finding, reviewed: list[Finding]) -> bool:
    """The intent job names a sentence that the review already reported."""
    if f.rule_id != "LM1" or not f.evidence:
        return False
    here = f.location.path if f.location else None
    return any(
        r.location is not None and r.location.path == here and same_text(f.evidence, r.evidence)
        for r in reviewed
    )


class LlmStage:
    def __init__(
        self,
        options: LlmOptions,
        provider: Provider | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.options = options
        self.budget = options.budget
        self.clock = clock
        self.start = clock()
        self.used_in = 0
        self.used_out = 0
        self.failures = 0
        self.stopped: str | None = None
        self.provider: Provider | None = provider
        if provider is None:
            try:
                self.provider = make_provider(options)
            except ProviderError as exc:
                self.stopped = f"{options.provider}: {exc}"
        self._log_ready = False

    # -- metering ----------------------------------------------------------------------

    def _log(self, plugin: str, job: str, endpoint: str, sha: str, body: bytes) -> None:
        path = self.options.log_path
        if path is None:
            return
        if not self._log_ready:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            os.close(fd)
            os.chmod(path, 0o600)
            self._log_ready = True
        line = {
            "plugin": plugin,
            "job": job,
            "endpoint": endpoint,
            "sha256": sha,
            "bytes": len(body),
            "request": body.decode("utf-8", "replace"),
        }
        with Path(path).open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(line) + "\n")

    def _metered(self, plugin: str, calls: list[LlmCall]) -> Provider:
        stage = self
        assert self.provider is not None
        inner: Provider = self.provider

        class Metered:
            name = inner.name
            model = inner.model

            def complete_json(
                self, system: str, user: str, schema: dict[str, Any], max_output_tokens: int
            ) -> Completion:
                job = _job_of(user)
                if stage.stopped:
                    raise _Exhausted("llm_stopped", stage.stopped)
                if stage.clock() - stage.start > stage.budget.max_seconds:
                    raise _Exhausted(
                        "llm_budget_exhausted",
                        f"the LLM time budget ({stage.budget.max_seconds:.0f} s) is used up",
                    )
                est = estimate_tokens(system) + estimate_tokens(user)
                if stage.used_in + est > stage.budget.max_input_tokens:
                    raise _Exhausted(
                        "llm_budget_exhausted",
                        f"the input-token budget ({stage.budget.max_input_tokens}) is used up",
                    )
                out_room = stage.budget.max_output_tokens - stage.used_out
                if out_room <= 0:
                    raise _Exhausted("llm_budget_exhausted", "the output-token budget is used up")
                t0 = stage.clock()
                try:
                    done = inner.complete_json(
                        system, user, schema, min(max_output_tokens, out_room)
                    )
                except ProviderError as exc:
                    body = (system + "\n\n" + user).encode("utf-8")
                    sha = digest(body)
                    stage.used_in += est
                    calls.append(
                        LlmCall(
                            job=job,
                            endpoint=inner.name,
                            bytes_sent=len(body),
                            sha256=sha,
                            input_tokens=est,
                            output_tokens=0,
                            duration_ms=int((stage.clock() - t0) * 1000),
                            ok=False,
                        )
                    )
                    stage._log(plugin, job, inner.name, sha, body)
                    if exc.reason in ("unavailable", "auth"):
                        stage.failures += 1
                        if stage.failures >= STOP_AFTER:
                            stage.stopped = (
                                f"{inner.name} failed {STOP_AFTER} times in a row: {exc}"
                            )
                    else:
                        stage.failures = 0
                    raise
                stage.failures = 0
                stage.used_in += max(done.input_tokens, est)
                stage.used_out += done.output_tokens
                calls.append(
                    LlmCall(
                        job=job,
                        endpoint=done.endpoint,
                        bytes_sent=done.bytes_sent,
                        sha256=done.sha256,
                        input_tokens=done.input_tokens,
                        output_tokens=done.output_tokens,
                        duration_ms=int((stage.clock() - t0) * 1000),
                        ok=True,
                    )
                )
                stage._log(plugin, job, done.endpoint, done.sha256, done.raw_request)
                return done

        return Metered()

    # -- one plugin --------------------------------------------------------------------

    def run(
        self,
        plugin: Plugin,
        findings: list[Finding],
        card: CapabilityCard,
        ctx: AnalysisContext,
        rules: dict[str, Rule],
    ) -> LlmOutcome:
        calls: list[LlmCall] = []
        issues: list[CompletenessIssue] = []
        merged = JobResult()
        model = self.provider.model if self.provider else self.options.model
        name = self.provider.name if self.provider else self.options.provider

        def outcome() -> LlmOutcome:
            return self._apply(findings, merged, issues, calls, name, model)

        if self.stopped:
            issues.append(_issue("llm_stopped", self.stopped))
            return outcome()
        provider = self._metered(plugin.name, calls)
        jctx = JobContext(
            rules=rules,
            read_text=ctx.read_text,
            root=ctx.root,
            paths=frozenset(f.path for f in plugin.files),
            language=self.budget.language,
            max_output_tokens=MAX_OUTPUT_PER_REQUEST,
            max_request_tokens=self.budget.max_request_tokens,
        )
        to_confirm = sorted(
            (f for f in findings if f.severity != Severity.CRITICAL),
            key=lambda f: _SEVERITY_ORDER.index(f.severity),
        )[: self.budget.max_findings]
        requests, left_out = review_requests(
            plugin, ctx, jctx, int(self.budget.max_input_tokens * REVIEW_SHARE)
        )
        if left_out:
            issues.append(_issue("llm_partial_review", left_out))
        jobs: list[Callable[[], JobResult]] = [
            partial(run_review, plugin, blocks, provider, jctx) for blocks in requests
        ]
        jobs.append(lambda: run_intent(plugin, card, provider, jctx))
        jobs += [lambda f=f: run_confirm(f, provider, jctx) for f in to_confirm]
        jobs.append(lambda: run_summary(plugin, card, provider, jctx))
        queue = deque(jobs)
        looked: set[tuple[str, str]] = set()
        while queue:
            try:
                r = queue.popleft()()
            except _Exhausted as exc:
                issues.append(_issue(exc.reason, str(exc)))
                break
            issues += r.issues
            seen = [f for f in merged.findings if f.rule_id in REVIEW_RULES]
            r.findings = [f for f in r.findings if not _repeats(f, seen)]
            merged.findings += r.findings
            merged.verdicts.update(r.verdicts)
            merged.summary = r.summary or merged.summary
            # A second look at each problem, before anything else uses up the budget.
            for f in r.findings:
                minor = f.rule_id == "LM1" and f.severity == Severity.LOW
                if not minor and _claim(f) not in looked:
                    looked.add(_claim(f))
                    queue.appendleft(partial(run_check, plugin, f, provider, jctx))
        return outcome()

    def _apply(
        self,
        findings: list[Finding],
        merged: JobResult,
        issues: list[CompletenessIssue],
        calls: list[LlmCall],
        provider: str,
        model: str,
    ) -> LlmOutcome:
        out: list[Finding] = []
        confirmed = disputed = 0
        # One LLM finding per rule and quote: several jobs can see the same sentence, and one
        # of them may have seen it only inside a static finding's evidence (no file location).
        claims: dict[tuple[str, str], Finding] = {}
        said: dict[tuple[str, str], str] = {}
        for f in merged.findings:
            kept = claims.get(_claim(f))
            if kept is None or (kept.location is None and f.location is not None):
                claims[_claim(f)] = f
            if f.fingerprint in merged.verdicts:
                said[_claim(f)] = merged.verdicts[f.fingerprint][0]
        # Models like to call an order to the agent an order to the reviewer as well.
        proven = [f for f in claims.values() if said.get(_claim(f)) == "confirmed"]
        proven = [f for f in proven if f.rule_id in REVIEW_RULES]
        for key, f in list(claims.items()):
            if f.rule_id == "LM2" and any(same_text(f.evidence, p.evidence) for p in proven):
                del claims[key]
        static = {f.fingerprint for f in findings}
        ours = [f for f in claims.values() if f.fingerprint not in static]
        for f in [*findings, *ours]:
            mine = f.rule_id in CHECKED_RULES
            verdict = said.get(_claim(f), "") if mine else ""
            verdict = verdict or merged.verdicts.get(f.fingerprint, ("", ""))[0]
            if f.severity == Severity.CRITICAL or verdict not in ("confirmed", "disputed"):
                out.append(f)
            elif verdict == "confirmed":
                confirmed += 1
                update: dict[str, Any] = {"tags": [*f.tags, CONFIRMED_TAG]}
                if mine:
                    # Confirmed means harm that the person would object to. How bad the first
                    # reader called it varies from model to model, so it does not decide.
                    update |= {"confidence": CHECKED_CONFIDENCE, "severity": Severity.HIGH}
                else:
                    update["confidence"] = min(1.0, round(f.confidence + CONFIRM_BOOST, 4))
                out.append(f.model_copy(update=update))
            else:
                disputed += 1
                out.append(f.model_copy(update={"tags": [*f.tags, UNCONFIRMED_TAG]}))
        usage = LlmUsage(
            provider=provider,
            model=model,
            input_tokens=sum(c.input_tokens for c in calls),
            output_tokens=sum(c.output_tokens for c in calls),
            bytes_sent=sum(c.bytes_sent for c in calls),
            calls=calls,
        )
        return LlmOutcome(
            findings=out,
            summary=merged.summary,
            confirmed=confirmed,
            disputed=disputed,
            usage=usage,
            issues=issues,
            explanations={fp: why for fp, (_, why) in merged.verdicts.items() if why},
        )
