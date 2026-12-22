"""The JSON report (schema ``pluginspector-report/1``)."""

from __future__ import annotations

from pluginspector.models import Report


def to_json(report: Report) -> str:
    return report.model_dump_json(by_alias=True, indent=2) + "\n"
