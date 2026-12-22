"""Problems found while parsing; recorded, never raised."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ParseIssue:
    reason: str
    detail: str
