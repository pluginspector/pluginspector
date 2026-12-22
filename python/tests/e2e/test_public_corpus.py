"""Real public plugins (fetched by `make corpus`) all build and give valid reports."""

import json
from pathlib import Path

import jsonschema
import pytest

from pluginspector.ingest.errors import NoPluginFound
from pluginspector.models import Report
from pluginspector.report.json_report import to_json
from pluginspector.schema_export import export_report_schema

from .conftest import REPOS


@pytest.mark.corpus
@pytest.mark.parametrize("repo", REPOS, ids=lambda p: p.name)
def test_public_corpus_builds(
    repo: Path, corpus_reports: dict[str, Report | NoPluginFound]
) -> None:
    report = corpus_reports[repo.name]
    if isinstance(report, NoPluginFound):  # pragma: no cover - the failure we look for
        pytest.fail(f"{repo.name}: {report}")
    assert report.plugins, f"{repo.name}: no plugins in report; errors={report.errors}"
    missing = [e for e in report.errors if "no plugin found" in e.lower()]
    assert not missing, missing
    jsonschema.validate(json.loads(to_json(report)), export_report_schema())


@pytest.mark.corpus
def test_corpus_was_fetched() -> None:
    assert REPOS, "run `make corpus` first"
