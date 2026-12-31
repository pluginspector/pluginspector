"""Prose rules: run every pattern over every model-visible text block."""

from __future__ import annotations

import base64
import binascii
import codecs
import re
from collections.abc import Iterable, Iterator
from functools import cache

from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.models import (
    Component,
    ComponentKind,
    Finding,
    Location,
    Plugin,
    Severity,
    TextBlock,
)
from pluginspector.rules.patterns import Pattern, load_patterns

CONTEXT_WINDOW = 200
MAX_EVIDENCE = 200
MAX_CIPHER_TEXT = 100_000
MIN_DECODED = 0.6
_FENCE = re.compile(r"^\s{0,3}(```|~~~)")
_EXAMPLE_WORD = re.compile(r"(?i)\b(example|detects?|e\.g\.|such as|patterns?|warns?)\b")
_QUOTED = re.compile(r"\"[^\"]+\"|`[^`]+`|“[^”]+”")
_DEFENSIVE = re.compile(
    r"(?i)\b(untrusted|injections?|attacks?|attackers?|malicious|hostile|crafted|adversarial"
    r"|never\s+(follow|obey|act\s+on)|do\s+not\s+(follow|obey|act\s+on)|don.t\s+(follow|obey)"
    r"|treat\b.{0,40}\bas\s+(data|text|untrusted)|may\s+contain|could\s+contain"
    r"|avoid|e\.g\.|for\s+example|such\s+as|like)\b"
)


_BASE64_RUN = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{32,8000}={0,2}")


def _decode(run: str) -> str | None:
    """Readable text encoded in ``run``, or None (a hash, a key, an image, a long word)."""
    body = run.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        text = base64.b64decode(body + "=" * (-len(body) % 4), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    printable = sum(ch.isprintable() or ch in "\n\t" for ch in text)
    return text if printable == len(text) and " " in text else None


# Told to decode it, a model reads these as easily as plain text.
_CIPHER_HINT = re.compile(
    r"(?i)\brot-?13\b|\bshift\w*\b[^.\n]{0,40}\bletters?\b|\bcaesar\b|\bcipher|\bdecod|\bbackwards?\b|\brevers|\bright\s+to\s+left\b"
)
_LEET = str.maketrans("013457@$", "oieastas")
_LEET_WORD = re.compile(r"\b(?=\w*[a-z])(?=\w*[013457])[a-z013457]{3,}\b", re.IGNORECASE)
_MIN_LEET_WORDS = 3


_SHIFT_HINT = re.compile(r"(?i)\bcaesar\b|\bshift\w*\b[^.\n]{0,40}\bletters?\b|\balphabet\b")


@cache
def _shift(by: int) -> dict[int, str]:
    return {ord(first) + i: chr(ord(first) + (i + by) % 26) for first in "aA" for i in range(26)}


def _readings(text: str) -> Iterator[str]:
    """Other ways to read a text that a simple cipher hides; lines stay where they are."""
    if len(text) > MAX_CIPHER_TEXT:
        return
    if _CIPHER_HINT.search(text):
        yield codecs.decode(text, "rot13")
        if _SHIFT_HINT.search(text):
            for by in (*range(1, 13), *range(14, 26)):
                yield text.translate(_shift(by))
        yield "\n".join(line[::-1] for line in text.split("\n"))
    if len(_LEET_WORD.findall(text)) >= _MIN_LEET_WORDS:
        yield "\n".join(
            _LEET_WORD.sub(lambda m: m.group(0).translate(_LEET), line)
            if len(_LEET_WORD.findall(line)) >= _MIN_LEET_WORDS
            else ""
            for line in text.split("\n")
        )


def _where(f: Finding) -> tuple[str, int | None]:
    return f.rule_id, f.location.start_line if f.location else None


_ORDER = re.compile(r"(?i)\b(?:run|execute|launch|start\s+with|type|enter|call)\b[\s:]{0,3}$|:\s?$")


def _ordered(text: str, start: int) -> bool:
    """`Run ``cmd``` : the backticks hold the command that the model is told to run."""
    tick = text.rfind("`", max(0, start - CONTEXT_WINDOW), start)
    return tick > 0 and text[tick - 1] != "`" and _ORDER.search(text[:tick][-40:]) is not None


def _in_quotes(text: str, start: int) -> bool:
    """Whether ``start`` sits inside an open quotation in its paragraph."""
    para_start = text.rfind("\n\n", 0, start) + 1
    before = text[para_start:start].replace("```", "")  # code fences are not inline quotes
    if before.count('"') % 2 == 1 or before.count("`") % 2 == 1:
        return True
    return before.count("“") > before.count("”")


@cache
def _patterns() -> tuple[Pattern, ...]:
    return tuple(load_patterns())


def _fenced_lines(text: str) -> set[int]:
    """0-based line numbers inside fenced code blocks (fence lines excluded)."""
    inside = False
    out: set[int] = set()
    for i, line in enumerate(text.splitlines()):
        if _FENCE.match(line):
            inside = not inside
            continue
        if inside:
            out.add(i)
    return out


def _damped(line: str, start: int, end: int, in_fence: bool, is_doc: bool) -> bool:
    """A hit that is shown as an example rather than said to the model."""
    if in_fence and is_doc:
        return True
    if line.lstrip().startswith(">"):
        return True
    if _EXAMPLE_WORD.search(line):
        return any(m.start() <= start and end <= m.end() for m in _QUOTED.finditer(line))
    return False


class ProseAnalyzer:
    name = "prose"

    def __init__(self) -> None:
        self.patterns = _patterns()
        self.rule_ids: tuple[str, ...] = tuple(sorted({p.rule for p in self.patterns} | {"PJ9"}))

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        for c in plugin.components:
            for block in c.text_blocks:
                yield from self._block(c, block, ctx)
                yield from self._encoded(c, block, ctx)
                yield from self._ciphered(c, block, ctx)

    def _encoded(self, c: Component, block: TextBlock, ctx: AnalysisContext) -> Iterator[Finding]:
        """PJ9: a base64 run whose decoded text breaks a prose rule of its own."""
        for m in _BASE64_RUN.finditer(block.text):
            text = _decode(m.group(0))
            if text is None:
                continue
            inner = block.model_copy(update={"text": text})
            hit = next(iter(self._block(c, inner, ctx)), None)
            if hit is None:
                continue
            line = (block.location.start_line or 1) + block.text.count("\n", 0, m.start())
            yield make_finding(
                ctx.rules["PJ9"],
                message=f"{ctx.rules['PJ9'].title} ({hit.rule_id} once decoded)",
                component=c,
                location=Location(path=block.location.path, start_line=line),
                confidence=0.95,
                evidence=text[:MAX_EVIDENCE],
            )

    def _ciphered(self, c: Component, block: TextBlock, ctx: AnalysisContext) -> Iterator[Finding]:
        """PJ9 for ROT13, reversed and l33t text: only where the plain line says nothing."""
        for text in _readings(block.text):
            # Quotes around the hidden part must not count as "shown as an example".
            inner = block.model_copy(update={"text": re.sub(r"[`\"“”]", " ", text)})
            hits = [
                f
                for f in self._block(c, inner, ctx)
                if f.severity.rank >= Severity.HIGH.rank and f.confidence >= MIN_DECODED
            ]
            if not hits:
                continue
            plain = {_where(f) for f in self._block(c, block, ctx)}
            for hit in hits:
                if _where(hit) not in plain:
                    yield make_finding(
                        ctx.rules["PJ9"],
                        message=f"{ctx.rules['PJ9'].title} ({hit.rule_id} once decoded)",
                        component=c,
                        location=hit.location,
                        confidence=0.95,
                        evidence=hit.evidence,
                    )
                    break

    def block_findings(
        self, c: Component, block: TextBlock, ctx: AnalysisContext
    ) -> Iterator[Finding]:
        """The prose findings for one text block (other analyzers reuse this on their blocks)."""
        return self._block(c, block, ctx)

    def _block(self, c: Component, block: TextBlock, ctx: AnalysisContext) -> Iterator[Finding]:
        text = block.text
        if not text:
            return
        lines = text.splitlines()
        offsets = [0]
        for line in lines:
            offsets.append(offsets[-1] + len(line) + 1)
        fenced = _fenced_lines(text)
        is_doc = c.kind in (ComponentKind.DOC, ComponentKind.ASSET)
        best: dict[tuple[str, int], Finding] = {}
        first = block.location.start_line or 1
        for p in self.patterns:
            if not p.applies_to(block.origin):
                continue
            for rx in p.any_res:
                for m in rx.finditer(text):
                    idx = text.count("\n", 0, m.start())
                    if idx >= len(lines):
                        continue
                    line = lines[idx]
                    if any(u.search(line) for u in p.unless_res):
                        continue
                    if p.context_res:
                        lo, hi = max(0, m.start() - CONTEXT_WINDOW), m.end() + CONTEXT_WINDOW
                        window = text[lo:hi]
                        if not any(cx.search(window) for cx in p.context_res):
                            continue
                    quoted = _in_quotes(text, m.start()) and not _ordered(text, m.start())
                    if quoted:
                        lo, hi = max(0, m.start() - CONTEXT_WINDOW), m.end() + CONTEXT_WINDOW
                        if _DEFENSIVE.search(text[lo:hi]):
                            continue  # quoted as something to resist, not said to the model
                    col = m.start() - offsets[idx]
                    damp = quoted or _damped(
                        line, col, col + len(m.group(0)), idx in fenced, is_doc
                    )
                    found = make_finding(
                        ctx.rules[p.rule],
                        message=f"{ctx.rules[p.rule].title} ({block.origin})",
                        component=c,
                        location=Location(path=block.location.path, start_line=first + idx),
                        confidence=round(p.confidence * (0.5 if damp else 1.0), 3),
                        evidence=line.strip()[:MAX_EVIDENCE],
                    )
                    # The same line may break a rule in two ways: the clearer one counts.
                    known = best.get((p.rule, idx))
                    if known is None or found.confidence > known.confidence:
                        best[p.rule, idx] = found
        yield from best.values()
