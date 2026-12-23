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


def inventory(
    clients: Iterable[str | Platform] | None = None,
    *,
    project: str | Path | None = None,
    home: str | Path | None = None,
) -> Report:
    """Scan every plugin installed for each client on this machine (and in ``project``)."""
    from pluginspector.ingest.errors import IngestError
    from pluginspector.ingest.inventory import discover_installed
    from pluginspector.reach.profiles import load_profiles
    from pluginspector.report.build import build_report
    from pluginspector.report.redact import redact

    found = discover_installed(
        load_profiles(),
        Path(home) if home is not None else Path.home(),
        Path(project) if project is not None else None,
        _platforms(clients),
    )
    plugins, errors = [], []
    for item in found:
        try:
            r = scan_target(str(item.path), ScanOptions(platforms={item.platform}))
        except IngestError as exc:
            errors.append(f"{item.platform}/{item.name}: {exc}")
            continue
        plugins += r.plugins
        errors += r.errors
    return redact(build_report("installed", plugins, errors))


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
