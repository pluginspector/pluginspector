"""Secrets never reach a report whole."""

from __future__ import annotations

MIN_SHOWN = 12


def mask(s: str) -> str:
    """First and last four characters; anything of 12 characters or fewer is fully hidden."""
    if len(s) <= MIN_SHOWN:
        return "****"
    return f"{s[:4]}…{s[-4:]}"
