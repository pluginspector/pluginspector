"""The one-line dependency summary shared by the terminal and Markdown reports."""

from __future__ import annotations

from pluginspector.models import DependencyReport

NOT_CHECKED = "Not checked for known vulnerabilities (use --online or --osv-db)."
_SOURCE = {"online": "OSV.dev", "offline": "an offline OSV snapshot"}


def dependencies_line(dr: DependencyReport) -> str:
    packages = {(d.ecosystem, d.name) for d in dr.dependencies}
    exact = {(d.ecosystem, d.name, d.version) for d in dr.dependencies if d.version}
    n = len(packages)
    head = f"{n} package{'s' if n != 1 else ''} ({len(exact)} at an exact version)"
    if dr.check == "skipped":
        return f"{head}. {NOT_CHECKED}"
    hit = sum(1 for v in dr.vulnerabilities.values() if v)
    return (
        f"{head}, checked against {_SOURCE[dr.check]}: {hit or 'none'} with known vulnerabilities."
    )
