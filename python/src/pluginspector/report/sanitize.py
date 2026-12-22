"""Make untrusted text safe to show: control, bidi and invisible characters become <U+XXXX>."""

from __future__ import annotations


def _unsafe(cp: int) -> bool:
    return (
        (cp < 0x20 and cp not in (0x0A, 0x09))
        or 0x7F <= cp <= 0x9F
        or 0x200B <= cp <= 0x200F
        or 0x202A <= cp <= 0x202E
        or 0x2066 <= cp <= 0x2069
        or cp == 0xFEFF
        or 0xE0000 <= cp <= 0xE007F
    )


def clean(s: str, max_len: int | None = None) -> str:
    out = "".join(f"<U+{ord(ch):04X}>" if _unsafe(ord(ch)) else ch for ch in s)
    if max_len is not None and len(out) > max_len:
        out = out[:max_len] + "…"
    return out


_MD_ESCAPES = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "|": "\\|",
    "`": "\\`",
    "[": "\\[",
    "]": "\\]",
    "*": "\\*",
}


def clean_md(s: str, max_len: int | None = None) -> str:
    """``clean``, then neutralize Markdown and HTML: untrusted text renders as text, on one line."""
    out = clean(s, max_len).replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return "".join(_MD_ESCAPES.get(ch, ch) for ch in out)
