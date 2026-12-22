"""Offline OSV lookups against tests/data/osv (trimmed copies of two public advisories)."""

import json
from pathlib import Path

from pluginspector.deps.osv import OfflineOsv, affected, to_vulnerability
from pluginspector.models import Dependency, Severity

DATA = Path(__file__).resolve().parents[1] / "data" / "osv"


def _dep(ecosystem: str, name: str, version: str | None) -> Dependency:
    return Dependency(ecosystem=ecosystem, name=name, version=version, declared_in="x")  # type: ignore[arg-type]


def test_offline_flags_lodash_4_17_20() -> None:
    vulns, issues = OfflineOsv(DATA).lookup(
        [_dep("npm", "lodash", "4.17.20"), _dep("npm", "lodash", "4.17.21")]
    )
    assert issues == []
    [v] = vulns["npm:lodash@4.17.20"]
    assert v.id == "GHSA-35jh-r3h4-6jhm"
    assert "CVE-2021-23337" in v.aliases
    assert v.severity == Severity.HIGH
    assert v.fixed == ["4.17.21"]
    assert v.url == "https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm"
    assert "npm:lodash@4.17.21" not in vulns


def test_offline_pypi_versions_list() -> None:
    vulns, _ = OfflineOsv(DATA).lookup(
        [_dep("PyPI", "Requests", "2.25.0"), _dep("PyPI", "requests", "2.32.0")]
    )
    [v] = vulns["PyPI:Requests@2.25.0"]
    assert v.severity == Severity.MEDIUM  # MODERATE
    assert "PyPI:requests@2.32.0" not in vulns


def test_ranges_without_versions_list() -> None:
    record = json.loads((DATA / "PyPI" / "GHSA-j8r2-6x86-q33q.json").read_text())
    for a in record["affected"]:
        a.pop("versions", None)
    assert affected(record, "PyPI", "requests", "2.30.0")
    assert not affected(record, "PyPI", "requests", "2.31.0")
    assert not affected(record, "PyPI", "requests", "2.2.0")
    assert not affected(record, "PyPI", "urllib3", "2.30.0")
    assert to_vulnerability(record, "PyPI", "requests").fixed == ["2.31.0"]


def test_last_affected() -> None:
    record = {
        "id": "X-1",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "a"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "1.0.0"}, {"last_affected": "1.2.0"}],
                    }
                ],
            }
        ],
    }
    assert affected(record, "npm", "a", "1.2.0")
    assert not affected(record, "npm", "a", "1.2.1")


def test_unpinned_dependency_not_looked_up() -> None:
    vulns, issues = OfflineOsv(DATA).lookup([_dep("npm", "lodash", None)])
    assert vulns == {}
    assert issues == []


def test_missing_snapshot_is_issue(tmp_path: Path) -> None:
    vulns, issues = OfflineOsv(tmp_path).lookup([_dep("npm", "lodash", "4.17.20")])
    assert vulns == {}
    assert [i.reason for i in issues] == ["osv_unavailable"]
