"""MkDocs hook: links from a docs page to files outside docs/ point at GitHub instead.

The docs are written to read well on GitHub, where `../CHANGELOG.md` works. On the site
those files do not exist, so such links are rewritten to the file on the main branch.
Links inside code spans and fenced blocks are left alone.
"""

from __future__ import annotations

import posixpath
import re
from typing import Any

BLOB = "https://github.com/pluginspector/pluginspector/blob/main/"
_LINK = re.compile(r"\]\((?P<target>[^)\s]+)\)")
_FENCE = re.compile(r"^\s*(```|~~~)")


def _outside(target: str, page_path: str) -> str | None:
    if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.IGNORECASE) or target.startswith(("#", "/")):
        return None
    path, sep, anchor = target.partition("#")
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(page_path), path))
    if not resolved.startswith("../"):
        return None
    repo_path = resolved[3:]
    if path.endswith("/"):
        repo_path += "/"
    return BLOB + repo_path + (sep + anchor if sep else "")


def _rewrite_text(text: str, page_path: str) -> str:
    def sub(m: re.Match[str]) -> str:
        url = _outside(m.group("target"), page_path)
        return f"]({url})" if url else m.group(0)

    return _LINK.sub(sub, text)


def rewrite(markdown: str, page_path: str) -> str:
    """``markdown`` of the page at ``page_path`` (relative to docs/) with outside links fixed."""
    out: list[str] = []
    fenced = False
    for line in markdown.split("\n"):
        if _FENCE.match(line):
            fenced = not fenced
            out.append(line)
            continue
        if fenced:
            out.append(line)
            continue
        parts = line.split("`")
        # Even-indexed parts are outside code spans.
        out.append(
            "`".join(_rewrite_text(p, page_path) if i % 2 == 0 else p for i, p in enumerate(parts))
        )
    return "\n".join(out)


def on_page_markdown(markdown: str, page: Any, **_: Any) -> str:
    return rewrite(markdown, page.file.src_uri)
