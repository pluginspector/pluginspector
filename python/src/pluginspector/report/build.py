"""Assemble the top-level report."""

from __future__ import annotations

from datetime import UTC, datetime

from pluginspector import __version__
from pluginspector.models import PluginReport, Report, ToolInfo


def build_report(target: str, plugins: list[PluginReport], errors: list[str]) -> Report:
    return Report(
        tool=ToolInfo(version=__version__),
        target=target,
        generated_at=datetime.now(UTC),
        plugins=plugins,
        errors=errors,
    )
