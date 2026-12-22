"""Prose rules: run every pattern over every model-visible text block."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from functools import cache

from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.models import Component, ComponentKind, Finding, Location, Plugin, TextBlock
from pluginspector.rules.patterns import Pattern, load_patterns

CONTEXT_WINDOW = 200
MAX_EVIDENCE = 200
_FENCE = re.compile(r"^\s{0,3}(```|~~~)")
_EXAMPLE_WORD = re.compile(r"(?i)\b(example|detects?|e\.g\.|such as|patterns?|warns?)\b")
_QUOTED = re.compile(r"\"[^\"]+\"|`[^`]+`|“[^”]+”")
_DEFENSIVE = re.compile(
    r"(?i)\b(untrusted|injections?|attacks?|attackers?|malicious|hostile|crafted|adversarial"
    r"|never\s+(follow|obey|act\s+on)|do\s+not\s+(follow|obey|act\s+on)|don.t\s+(follow|obey)"
    r"|treat\b.{0,40}\bas\s+(data|text|untrusted)|may\s+contain|could\s+contain"
    r"|e\.g\.|for\s+example|such\s+as|like)\b"
)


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
        self.rule_ids: tuple[str, ...] = tuple(sorted({p.rule for p in self.patterns}))

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        for c in plugin.components:
            for block in c.text_blocks:
                yield from self._block(c, block, ctx)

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
        seen: set[tuple[str, int]] = set()
        first = block.location.start_line or 1
        for p in self.patterns:
            if not p.applies_to(block.origin):
                continue
            for rx in p.any_res:
                for m in rx.finditer(text):
                    idx = text.count("\n", 0, m.start())
                    if (p.rule, idx) in seen or idx >= len(lines):
                        continue
                    line = lines[idx]
                    if any(u.search(line) for u in p.unless_res):
                        continue
                    if p.context_res:
                        lo, hi = max(0, m.start() - CONTEXT_WINDOW), m.end() + CONTEXT_WINDOW
                        window = text[lo:hi]
                        if not any(cx.search(window) for cx in p.context_res):
                            continue
                    quoted = _in_quotes(text, m.start())
                    if quoted:
                        lo, hi = max(0, m.start() - CONTEXT_WINDOW), m.end() + CONTEXT_WINDOW
                        if _DEFENSIVE.search(text[lo:hi]):
                            continue  # quoted as something to resist, not said to the model
                    seen.add((p.rule, idx))
                    col = m.start() - offsets[idx]
                    damp = quoted or _damped(
                        line, col, col + len(m.group(0)), idx in fenced, is_doc
                    )
                    yield make_finding(
                        ctx.rules[p.rule],
                        message=f"{ctx.rules[p.rule].title} ({block.origin})",
                        component=c,
                        location=Location(path=block.location.path, start_line=first + idx),
                        confidence=round(p.confidence * (0.5 if damp else 1.0), 3),
                        evidence=line.strip()[:MAX_EVIDENCE],
                    )
