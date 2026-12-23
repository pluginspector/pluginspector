"""The public Python API: ``from pluginspector import scan``."""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable
from pathlib import Path

from pluginspector.engine import ScanOptions, scan_target
from pluginspector.models import Platform, Report


def _platforms(values: Iterable[str | Platform] | None) -> set[Platform] | None:
    if values is None:
        return None
    out: set[Platform] = set()
    for v in values:
        try:
            out.add(Platform(str(v).strip().lower()))
        except ValueError:
            choices = ", ".join(p.value for p in Platform)
            raise ValueError(f"unknown platform {v!r} (choose from {choices})") from None
    return out


def scan(
    target: str,
    *,
    platforms: Iterable[str | Platform] | None = None,
    recursive: bool = False,
    previous: str | None = None,
    baseline: str | Path | None = None,
    options: ScanOptions | None = None,
) -> Report:
    """Scan a plugin, archive, git URL, marketplace or package and return the report.

    ``options`` carries everything else the CLI offers; ``platforms`` and ``recursive``
    override the matching fields in it. ``previous`` (a stored JSON report or any
    target) adds the update-risk rules.
    """
    opts = dataclasses.replace(options) if options is not None else ScanOptions()
    if platforms is not None:
        opts.platforms = _platforms(platforms)
    if recursive:
        opts.recursive = True
    if previous is not None:
        opts.previous = previous
    if baseline is not None:
        opts.baseline = Path(baseline)
    return scan_target(target, opts)
