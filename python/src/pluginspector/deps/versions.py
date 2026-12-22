"""Version ordering for OSV ranges: npm semver and PEP 440. Unparsable versions give None."""

from __future__ import annotations

import re
from typing import Any

_SEMVER = re.compile(r"^\s*[=v]*(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+\S*)?\s*$")
_PEP440 = re.compile(
    r"^\s*v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre>a|alpha|b|beta|c|rc|pre|preview)[-_.]?(?P<pre_n>\d*))?"
    r"(?:-(?P<post_implicit>\d+)|[-_.]?(?P<post>post|rev|r)[-_.]?(?P<post_n>\d*))?"
    r"(?:[-_.]?(?P<dev>dev)[-_.]?(?P<dev_n>\d*))?"
    r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?\s*$",
    re.I,
)
_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def semver_key(v: str) -> tuple[Any, ...] | None:
    m = _SEMVER.match(v)
    if not m:
        return None
    major, minor, patch = (int(g or 0) for g in m.groups()[:3])
    pre = m.group(4)
    if pre is None:
        return (major, minor, patch, (1,))
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (major, minor, patch, (0, ids))


def pep440_key(v: str) -> tuple[Any, ...] | None:
    m = _PEP440.match(v)
    if not m:
        return None
    release = [int(p) for p in m.group("release").split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    has_post = m.group("post") is not None or m.group("post_implicit") is not None
    if m.group("pre"):
        pre: tuple[int, int] = (_PRE_RANK[m.group("pre").lower()], int(m.group("pre_n") or 0))
    elif m.group("dev") and not has_post:
        pre = (-1, 0)  # 1.0.dev1 sorts before 1.0a1
    else:
        pre = (9, 0)
    post = int(m.group("post_implicit") or m.group("post_n") or 0) if has_post else -1
    dev = (0, int(m.group("dev_n") or 0)) if m.group("dev") else (1, 0)
    return (int(m.group("epoch") or 0), tuple(release), pre, post, dev)
