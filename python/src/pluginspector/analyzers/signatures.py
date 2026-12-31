"""SG1: files that match a YARA signature (the built-in pack plus the user's own rules)."""

from __future__ import annotations

import os
import posixpath
import re
from collections.abc import Iterable, Iterator
from functools import lru_cache
from pathlib import Path

import yara

from pluginspector._paths import shared_dir
from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.models import (
    CompletenessIssue,
    Component,
    ComponentKind,
    Finding,
    Location,
    Plugin,
    Severity,
)
from pluginspector.report.redact import redact_text

ENV_DIR = "PLUGINSPECTOR_SIGNATURES_DIR"
TIMEOUT_SECONDS = 5
_EXTERNALS = {"extension": ""}
_SEVERITIES = {s.value: s for s in Severity}
# An attack in a document that explains attacks. It still counts, but not as code that runs.
_EXPLAINS = re.compile(
    r"(?i)\b(?:attack(?:er|s)?|malicious|vulnerab\w+|exploit\w*|dangerous|unsafe|insecure|payloads?"
    r"|red\s+flags?|detect\w*|never|footguns?)\b"
)
_TEST = re.compile(r"(?:^|/)(?:tests?|__tests__)/|\.(?:test|spec)\.\w+$")
EXPLAINED_CONFIDENCE = 0.4
EXPLAINED_WINDOW = 600


def _sources(extra: Path | None) -> list[Path]:
    files = sorted((shared_dir() / "signatures" / "yara").glob("*.yar"))
    if extra is not None and extra.is_dir():
        files += sorted(extra.glob("*.yar"))
    return files


@lru_cache(maxsize=4)
def _compile(extra: str | None) -> tuple[yara.Rules, tuple[CompletenessIssue, ...]]:
    good: dict[str, str] = {}
    issues: list[CompletenessIssue] = []
    for i, path in enumerate(_sources(Path(extra) if extra else None)):
        try:
            yara.compile(filepath=str(path), externals=_EXTERNALS)
        except yara.Error as exc:
            issues.append(
                CompletenessIssue(
                    reason="signatures_invalid",
                    path=str(path),
                    analyzer="signatures",
                    detail=str(exc)[:300],
                )
            )
            continue
        good[f"ns{i}"] = str(path)
    return yara.compile(filepaths=good, externals=_EXTERNALS), tuple(issues)


def load_pack(extra: Path | None) -> tuple[yara.Rules, list[CompletenessIssue]]:
    """The compiled pack (once per process): built-in rules plus every ``*.yar`` in ``extra``."""
    rules, issues = _compile(str(extra) if extra else None)
    return rules, list(issues)


def _read(root: Path, rel: str) -> bytes | None:
    p = root / rel
    try:
        if p.is_symlink() or not p.is_file() or root.resolve() not in p.resolve().parents:
            return None
        return p.read_bytes()
    except OSError:
        return None


def _evidence(match: yara.Match) -> tuple[str | None, int | None]:
    for s in match.strings:
        for inst in s.instances:
            text = bytes(inst.matched_data).decode("utf-8", errors="replace")
            return redact_text(text.strip()), inst.offset
    return None, None


class SignaturesAnalyzer:
    name = "signatures"
    rule_ids: tuple[str, ...] = ("SG1",)

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        extra = os.environ.get(ENV_DIR)
        rules, issues = load_pack(Path(extra) if extra else None)
        ctx.issues.extend(i for i in issues if i not in ctx.issues)
        docs = {c.location.path for c in plugin.components if c.kind is ComponentKind.DOC}
        # Tests of a scanner hold samples. The reach step lowers them when nothing loads the file.
        tests = {
            c.location.path: c
            for c in plugin.components
            if c.kind is ComponentKind.SCRIPT and _TEST.search(c.location.path)
        }
        for f in plugin.files:
            if f.is_symlink or f.skipped_reason is not None:
                continue
            data = _read(ctx.root, f.path)
            if data:
                yield from self._match(rules, f.path, data, ctx, f.path in docs, tests.get(f.path))

    def _match(
        self,
        rules: yara.Rules,
        path: str,
        data: bytes,
        ctx: AnalysisContext,
        is_doc: bool,
        component: Component | None,
    ) -> Iterator[Finding]:
        ext = posixpath.splitext(path)[1].lower()
        try:
            matches = rules.match(data=data, timeout=TIMEOUT_SECONDS, externals={"extension": ext})
        except yara.TimeoutError:
            ctx.issues.append(
                CompletenessIssue(reason="signature_timeout", path=path, analyzer="signatures")
            )
            return
        except yara.Error as exc:
            ctx.issues.append(
                CompletenessIssue(
                    reason="signature_error", path=path, analyzer="signatures", detail=str(exc)
                )
            )
            return
        for m in matches:
            meta = m.meta or {}
            evidence, offset = _evidence(m)
            line = data[:offset].count(b"\n") + 1 if offset is not None else None
            description = str(meta.get("description") or "matches a malware signature")
            severity = _SEVERITIES.get(str(meta.get("severity", "")).lower(), Severity.HIGH)
            confidence = 1.0
            if is_doc and offset is not None:
                around = data[max(0, offset - EXPLAINED_WINDOW) : offset + EXPLAINED_WINDOW]
                if _EXPLAINS.search(around.decode("utf-8", errors="replace")):
                    severity = min(severity, Severity.HIGH, key=lambda s: s.rank)
                    confidence = EXPLAINED_CONFIDENCE
            yield make_finding(
                ctx.rules["SG1"],
                message=f"{path} matches {m.rule}: {description}",
                component=component,
                location=Location(path=path, start_line=line),
                evidence=evidence,
                severity=severity,
                confidence=confidence,
            )
