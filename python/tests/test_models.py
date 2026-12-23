import json
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from pluginspector._paths import shared_dir
from pluginspector.models import Finding, Report, Severity, ToolInfo
from pluginspector.schema_export import export_report_schema


def test_severity_points_and_rank() -> None:
    assert [s.points for s in Severity] == [5, 10, 25, 50]
    assert Severity.LOW.rank < Severity.CRITICAL.rank


def test_finding_confidence_bounds() -> None:
    with pytest.raises(ValidationError):
        Finding(
            rule_id="MF1",
            title="t",
            severity=Severity.LOW,
            confidence=1.5,
            message="m",
            component_id=None,
            location=None,
            fingerprint="x",
        )


def test_report_roundtrip_uses_schema_alias() -> None:
    r = Report(
        tool=ToolInfo(version="0.0.1"),
        target="x",
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
        plugins=[],
    )
    d = json.loads(r.model_dump_json(by_alias=True))
    assert d["schema"] == "pluginspector-report/1"
    assert Report.model_validate(d) == r


def test_committed_schema_up_to_date() -> None:
    path = shared_dir() / "schema" / "pluginspector-report.schema.json"
    committed = json.loads(path.read_text())
    assert committed == export_report_schema()


def test_platform_sets_serialize_in_a_fixed_order() -> None:
    # Set order follows the per-process hash seed; reports must not.
    import os
    import subprocess
    import sys
    from pathlib import Path

    fixture = Path(__file__).resolve().parent / "fixtures" / "plugins" / "multi-client"
    code = (
        "import json,sys;from pluginspector.engine import ScanOptions,scan_target;"
        "p=scan_target(sys.argv[1],ScanOptions()).plugins[0].plugin;"
        "print(json.dumps(p.model_dump(mode='json')['targets']),"
        "json.dumps(p.model_dump(mode='json')['platforms_found']))"
    )
    outs = set()
    for seed in ("1", "2", "3", "4"):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        r = subprocess.run(  # noqa: S603 - our own code, fixed arguments
            [sys.executable, "-c", code, str(fixture)],
            capture_output=True,
            text=True,
            env=env,
            check=True,
        )
        outs.add(r.stdout)
    assert len(outs) == 1, outs
