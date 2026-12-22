"""The last step before any output: every secret in a report is masked, wherever it sits."""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Any

from pydantic import BaseModel

from pluginspector.analyzers.secrets import find, looks_secret
from pluginspector.utils.masking import mask

_SECRET_NAME = re.compile(r"(?i)key|token|secret|password|passwd|authorization|credential")
# The shortest match any detector can make (a Slack token: `xoxb-` and 10 more characters).
MIN_SECRET_LEN = 15


@lru_cache(maxsize=65536)
def redact_text(s: str) -> str:
    if len(s) < MIN_SECRET_LEN:
        return s
    hits = find(s)
    if not hits:
        return s
    out: list[str] = []
    pos = 0
    for h in hits:
        if h.start < pos:
            continue
        out.append(s[pos : h.start])
        out.append(mask(s[h.start : h.end]))
        pos = h.end
    out.append(s[pos:])
    return "".join(out)


def _walk(value: Any, key: str | None = None) -> Any:
    if isinstance(value, str):
        if key is not None and _SECRET_NAME.search(key) and looks_secret(value):
            return mask(value)
        return redact_text(value)
    if isinstance(value, dict):
        return {k: _walk(v, k if isinstance(k, str) else None) for k, v in value.items()}
    if isinstance(value, list):
        return [_walk(v) for v in value]
    return value


def redact[M: BaseModel](model: M) -> M:
    """A copy of ``model`` with every string passed through the secret detector."""
    return type(model).model_validate(_walk(model.model_dump(mode="python")))
