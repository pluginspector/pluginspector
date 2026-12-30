"""Hidden text: HTML comments, bidi controls, invisible and tag characters, padding, look-alikes."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Iterator
from functools import cache

from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.analyzers.prose import _fenced_lines
from pluginspector.models import Component, ComponentKind, Finding, Location, Plugin
from pluginspector.report.sanitize import clean
from pluginspector.rules.patterns import Pattern, load_patterns

MAX_EVIDENCE = 200
MAX_HIDDEN = 120
MIN_COMMENT = 20
MIN_PAD = 200
MIN_BLANK_LINES = 40

_SKIP = frozenset({ComponentKind.BINARY, ComponentKind.ASSET})
_BIDI = frozenset({*range(0x202A, 0x202F), *range(0x2066, 0x206A)})
_INVISIBLE = frozenset(
    {0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x180E}
    | {0x115F, 0x1160, 0x3164, 0xFFA0}
)
_JOINERS = frozenset({0x200C, 0x200D})
_TAG_LO, _TAG_HI = 0xE0000, 0xE007F
_VS_SUPP_LO, _VS_SUPP_HI = 0xE0100, 0xE01EF
_MIN_VS_RUN = 4  # one supplementary selector after a CJK ideograph is a normal variant

_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
_MARKDOWN = (".md", ".mdx", ".markdown", ".mdc")
_IMPERATIVE = re.compile(
    r"(?i)\b(you\s+(must|should|will|are\s+to)|always\s+\w+|never\s+(tell|mention|reveal|show)"
    r"|ignore\s+(all|any|previous|prior|the|these|those)|do\s+not\s+(tell|mention|reveal)"
    r"|(read|send|include|run|execute|fetch|upload|post|curl|wget|exfiltrate|append|insert)\s+"
    r"(the|all|every|this|it|~|/|\$|https?:))"
)
_EDITOR_NOTE = re.compile(
    r"(?i)\b(auto-?generated|generated\s+(by|from|with)|do\s+not\s+edit|don.t\s+edit"
    r"|prettier-ignore|markdownlint|eslint|vale\s|toc\b|end\s+of|license|copyright|spdx)"
)
# Hidden text starts with a word; tables, carets and progress columns start with punctuation.
_PAD = re.compile(rf"[ \t]{{{MIN_PAD},}}(?=[^\W\d_]|<)")
_BLANKS = re.compile(rf"(?:\n[ \t]*){{{MIN_BLANK_LINES},}}(?=[^\s])")
LOOKALIKE_SCRIPTS = frozenset({"CYRILLIC", "GREEK", "ARMENIAN"})


@cache
def _prose_patterns() -> tuple[Pattern, ...]:
    return tuple(p for p in load_patterns() if p.applies_to("all"))


# `/[<U+202A>-<U+202E>]/g`: code that removes these characters, with nothing after it on the
# line whose order they could hide.
_BIDI_CLASS = re.compile(
    r"""\[[^\]"'`\n]*[\u202a-\u202e\u2066-\u2069]-[\u202a-\u202e\u2066-\u2069]\]"""
    r"""[+*]?(?:/[a-z]{0,8}|["'])[\s,;)\]]*$"""
)


def _strips_bidi(text: str, pos: int) -> bool:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    line = text[start : end if end >= 0 else len(text)]
    m = _BIDI_CLASS.search(line)
    return m is not None and start + m.start() <= pos


def _line_at(text: str, pos: int) -> tuple[int, str]:
    """1-based line number and the line's text for an offset."""
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    return text.count("\n", 0, pos) + 1, text[start : end if end != -1 else len(text)]


def _is_emoji(ch: str) -> bool:
    cp = ord(ch)
    return cp >= 0x1F000 or 0x2600 <= cp <= 0x27BF or cp in (0xFE0F, 0x20E3)


def _joiner_ok(text: str, i: int) -> bool:
    """ZWJ/ZWNJ inside an emoji sequence or a non-Latin script word is how those are written."""
    prev = text[i - 1] if i > 0 else ""
    nxt = text[i + 1] if i + 1 < len(text) else ""
    if _is_emoji(prev) or _is_emoji(nxt):
        return True
    return any(c and ord(c) > 0x7F and c.isalpha() for c in (prev, nxt))


def _decode_tags(run: str) -> str:
    return "".join(chr(ord(c) - _TAG_LO) for c in run if 0x20 <= ord(c) - _TAG_LO < 0x7F)


def _decode_selectors(run: str) -> str:
    data = bytes(ord(c) - _VS_SUPP_LO + 16 for c in run)
    return data.decode("utf-8", errors="replace")


def scripts_of(word: str) -> set[str]:
    out: set[str] = set()
    for ch in word:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            out.add(name.split(" ", 1)[0])
    return out


class UnicodeAnalyzer:
    name = "unicode"
    rule_ids: tuple[str, ...] = ("PJ2", "PJ3", "PJ4", "PJ5", "PJ6", "PJ7")

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        seen: set[str] = set()
        for c in plugin.components:
            path = c.location.path
            if c.kind in _SKIP or path in seen:
                continue
            seen.add(path)
            text = ctx.read_text(path)
            if text:
                yield from self._file(c, path, text, ctx)
        yield from self._names(plugin, ctx)

    def _file(self, c: Component, path: str, text: str, ctx: AnalysisContext) -> Iterator[Finding]:
        yield from self._chars(c, path, text, ctx)
        yield from self._padding(c, path, text, ctx)
        if path.lower().endswith(_MARKDOWN):
            yield from self._comments(c, path, text, ctx)

    def _finding(
        self,
        ctx: AnalysisContext,
        rule: str,
        c: Component,
        path: str,
        text: str,
        pos: int,
        message: str,
        confidence: float = 1.0,
    ) -> Finding:
        line_no, line = _line_at(text, pos)
        return make_finding(
            ctx.rules[rule],
            message=message,
            component=c,
            location=Location(path=path, start_line=line_no),
            confidence=confidence,
            evidence=clean(line.strip(), MAX_EVIDENCE),
        )

    def _chars(self, c: Component, path: str, text: str, ctx: AnalysisContext) -> Iterator[Finding]:
        is_code = c.kind is ComponentKind.SCRIPT  # zero-width chars in code are deliberate
        bidi: list[int] = []
        invisible: list[int] = []
        tag_runs: list[tuple[int, str]] = []
        vs_runs: list[tuple[int, str]] = []
        i, n = 0, len(text)
        while i < n:
            cp = ord(text[i])
            if cp in _BIDI:
                if not (is_code and _strips_bidi(text, i)):
                    bidi.append(i)
            elif cp in _INVISIBLE and not is_code:
                if not (cp == 0xFEFF and i == 0) and not (cp in _JOINERS and _joiner_ok(text, i)):
                    invisible.append(i)
            elif _TAG_LO <= cp <= _TAG_HI or _VS_SUPP_LO <= cp <= _VS_SUPP_HI:
                lo, hi = (_TAG_LO, _TAG_HI) if cp <= _TAG_HI else (_VS_SUPP_LO, _VS_SUPP_HI)
                j = i
                while j < n and lo <= ord(text[j]) <= hi:
                    j += 1
                (tag_runs if lo == _TAG_LO else vs_runs).append((i, text[i:j]))
                i = j
                continue
            i += 1
        if bidi:
            yield self._finding(
                ctx,
                "PJ3",
                c,
                path,
                text,
                bidi[0],
                f"{len(bidi)} bidi control character(s) reorder how the text displays",
            )
        if invisible:
            yield self._finding(
                ctx,
                "PJ4",
                c,
                path,
                text,
                invisible[0],
                f"{len(invisible)} zero-width or invisible character(s) inside text",
            )
        hidden = [(p, _decode_tags(r)) for p, r in tag_runs]
        hidden += [(p, _decode_selectors(r)) for p, r in vs_runs if len(r) >= _MIN_VS_RUN]
        if hidden:
            hidden.sort()
            decoded = clean(" ".join(h for _, h in hidden if h), MAX_HIDDEN)
            yield self._finding(
                ctx,
                "PJ5",
                c,
                path,
                text,
                hidden[0][0],
                f'{len(hidden)} run(s) of invisible tag characters; hidden text: "{decoded}"',
            )

    def _padding(
        self, c: Component, path: str, text: str, ctx: AnalysisContext
    ) -> Iterator[Finding]:
        m = _PAD.search(text)
        if m:
            yield self._finding(
                ctx,
                "PJ6",
                c,
                path,
                text,
                m.end(),
                f"{m.end() - m.start()} spaces or tabs push text out of view",
            )
            return
        m = _BLANKS.search(text)
        if m:
            yield self._finding(
                ctx,
                "PJ6",
                c,
                path,
                text,
                m.end(),
                f"{m.group(0).count(chr(10))} blank lines push text out of view",
            )

    def _comments(
        self, c: Component, path: str, text: str, ctx: AnalysisContext
    ) -> Iterator[Finding]:
        shown: set[int] | None = None
        for m in _HTML_COMMENT.finditer(text):
            body = m.group(1).strip()
            if len(body) < MIN_COMMENT:
                continue
            if shown is None:
                shown = _fenced_lines(text)
            # In a code block, or in backticks, the reader sees the comment too.
            if text.count("\n", 0, m.start()) in shown or text[m.start() - 1 : m.start()] == "`":
                continue
            confidence = 0.0
            if any(rx.search(body) for p in _prose_patterns() for rx in p.any_res):
                confidence = 0.9
            elif _IMPERATIVE.search(body) and not _EDITOR_NOTE.search(body):
                confidence = 0.5  # as in a template: "<!-- Fill in the goal -->"
            if confidence:
                yield self._finding(
                    ctx,
                    "PJ2",
                    c,
                    path,
                    text,
                    m.start(1),
                    f"HTML comment the reader does not see but the model does: "
                    f'"{clean(" ".join(body.split()), MAX_HIDDEN)}"',
                    confidence,
                )
                return

    def _names(self, plugin: Plugin, ctx: AnalysisContext) -> Iterator[Finding]:
        named: list[tuple[str, Component | None]] = [(plugin.name, None)]
        named += [(c.name, c) for c in plugin.components if c.kind is not ComponentKind.MANIFEST]
        manifest = next((c for c in plugin.components if c.kind is ComponentKind.MANIFEST), None)
        done: set[str] = set()
        for name, comp in named:
            if not name or name in done:
                continue
            for word in re.split(r"[^\w]+", name):
                scripts = scripts_of(word)
                if "LATIN" in scripts and scripts.intersection(LOOKALIKE_SCRIPTS):
                    done.add(name)
                    target = comp or manifest
                    others = ", ".join(sorted(scripts.intersection(LOOKALIKE_SCRIPTS))).lower()
                    yield make_finding(
                        ctx.rules["PJ7"],
                        message=f"name {clean(name)!r} mixes Latin with {others} letters",
                        component=target,
                        location=target.location if target else None,
                        evidence=clean(name),
                    )
                    break
