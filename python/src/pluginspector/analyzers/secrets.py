"""Secrets committed in a plugin: known formats (SE1), private keys (SE2), high entropy (SE3)."""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache

import yaml

from pluginspector._paths import shared_dir
from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.models import Component, Finding, Location, Plugin
from pluginspector.utils.masking import mask

MIN_ENTROPY = 3.5
LOW_CONFIDENCE = 0.4
EXAMPLE_CONFIDENCE = 0.3
SHOWN_IN_DOC = 0.5
KEY_BODY_WINDOW = 20_000
# Words and keyboard runs nobody gets from a key generator.
_EXAMPLE = re.compile(r"(?i)example|sample|dummy|placeholder|fake|abcdefgh|ghijklmn|12345678")
_DOC_SUFFIXES = (".md", ".mdx", ".markdown", ".mdc", ".rst", ".txt")
_FENCE = re.compile(r"^\s*(```|~~~)")  # list-nested fences are indented
_INLINE_CODE = re.compile(r"`[^`\n]+`")
_LOW_DIRS = {"tests", "test", "fixtures", "examples"}
_ASSIGNMENT = re.compile(
    r"(?i)\b[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)\b[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9+/_\-.]{20,})"
)
_PLACEHOLDER = re.compile(r"(?i)^(?:x+|changeme|your[_-]|<.*>|\$\{.*\}|example)")
_ENV_REF = re.compile(r"^(?:\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%)")
_CODE_REF = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+")  # process.env.X, a.b.c


@dataclass(frozen=True)
class SecretHit:
    name: str
    start: int
    end: int
    rule_id: str


@dataclass(frozen=True)
class _Format:
    name: str
    regex: re.Pattern[str]
    rule: str


@cache
def _formats() -> tuple[_Format, ...]:
    raw = yaml.safe_load((shared_dir() / "data" / "secret_formats.yaml").read_text("utf-8"))
    return tuple(_Format(f["name"], re.compile(f["regex"]), f["rule"]) for f in raw)


def entropy(s: str) -> float:
    counts = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def looks_secret(value: str) -> bool:
    """A value that is long, random-looking, and not a placeholder, path, URL or env reference."""
    if len(value) < 20 or _PLACEHOLDER.match(value) or _ENV_REF.match(value):
        return False
    if value.startswith(("/", "./", "../")) or "://" in value or " " in value.strip():
        return False
    if _CODE_REF.match(value) or not any(ch.isdigit() for ch in value):
        return False
    return entropy(value) >= MIN_ENTROPY


def find(text: str) -> list[SecretHit]:
    """Every secret in ``text``: known formats first, then high-entropy secret assignments."""
    hits: list[SecretHit] = []
    taken: list[tuple[int, int]] = []
    for f in _formats():
        for m in f.regex.finditer(text):
            if f.rule == "SE2" and "-----END " not in text[m.end() : m.end() + KEY_BODY_WINDOW]:
                continue  # the header alone is a mention, not a key
            span = m.span(1) if m.re.groups else m.span()
            hits.append(SecretHit(f.name, span[0], span[1], f.rule))
            taken.append(span)
    for m in _ASSIGNMENT.finditer(text):
        start, end = m.span(1)
        value = m.group(1)
        if _ENV_REF.match(text[start - 1 : end] if start else value) or any(
            a < end and start < b for a, b in taken
        ):
            continue
        if text[start - 1 : start] not in ("$", "%") and looks_secret(value):
            hits.append(SecretHit("High-entropy secret", start, end, "SE3"))
    return sorted(hits, key=lambda h: h.start)


class SecretsAnalyzer:
    name = "secrets"
    rule_ids: tuple[str, ...] = ("SE1", "SE2", "SE3")

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        by_path: dict[str, Component] = {}
        for c in plugin.components:
            by_path.setdefault(c.location.path, c)
        for entry in plugin.files:
            if entry.is_binary or entry.is_symlink or entry.skipped_reason:
                continue
            text = ctx.read_text(entry.path)
            if not text:
                continue
            groups: dict[tuple[str, str], list[SecretHit]] = {}
            for h in find(text):
                groups.setdefault((h.rule_id, h.name), []).append(h)
            low = bool(_LOW_DIRS.intersection(entry.path.split("/")[:-1]))
            shown = _shown_spans(text) if entry.path.lower().endswith(_DOC_SUFFIXES) else []
            for (rule_id, name), found in groups.items():
                scored = [(_confidence(text, h, low, shown), -h.start, h) for h in found]
                confidence, _, best = max(scored, key=lambda t: (t[0], t[1]))
                yield make_finding(
                    ctx.rules[rule_id],
                    message=f"{name}: {len(found)} occurrence(s); shown masked",
                    component=by_path.get(entry.path),
                    location=Location(
                        path=entry.path, start_line=text.count("\n", 0, best.start) + 1
                    ),
                    confidence=confidence,
                    evidence=mask(text[best.start : best.end]),
                )


def _shown_spans(text: str) -> list[tuple[int, int]]:
    """Character spans of Markdown code: fenced blocks and inline backtick spans."""
    spans: list[tuple[int, int]] = []
    pos, start, inside = 0, 0, False
    for line in text.splitlines(keepends=True):
        if _FENCE.match(line):
            if inside:
                spans.append((start, pos + len(line)))
            else:
                start = pos
            inside = not inside
        elif not inside:
            spans.extend((pos + m.start(), pos + m.end()) for m in _INLINE_CODE.finditer(line))
        pos += len(line)
    if inside:
        spans.append((start, pos))
    return spans


def _confidence(text: str, hit: SecretHit, low: bool, shown: list[tuple[int, int]]) -> float:
    value = 1.0
    if _EXAMPLE.search(text[hit.start : hit.end]):
        value = EXAMPLE_CONFIDENCE
    elif low:
        value = LOW_CONFIDENCE
    if any(a <= hit.start and hit.end <= b for a, b in shown):
        value *= SHOWN_IN_DOC
    return round(value, 3)
