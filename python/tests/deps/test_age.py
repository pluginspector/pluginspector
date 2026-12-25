"""SU14: packages nobody has looked at yet, and names nobody has registered."""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from email.message import Message
from pathlib import Path
from typing import IO, Any

import pytest

from pluginspector.deps import http
from pluginspector.deps.age import PackageAges, told_to_install
from pluginspector.engine import ScanOptions, scan_target
from pluginspector.models import Dependency, Finding, Severity

RULE = Path(__file__).resolve().parents[1] / "fixtures" / "rules" / "SU14"


def ago(days: int) -> str:
    return (datetime.now(UTC) - timedelta(days=days)).isoformat().replace("+00:00", "Z")


class Registry:
    """npm, PyPI and OSV.dev, as far as these tests need them."""

    def __init__(self, npm: dict[str, int] | None = None, pypi: dict[str, int] | None = None):
        self.npm, self.pypi = npm or {}, pypi or {}
        self.asked: list[str] = []

    def __call__(self, req: urllib.request.Request, timeout: float) -> IO[bytes]:
        url = req.full_url
        self.asked.append(url)
        doc: Any
        if "api.osv.dev" in url:
            queries = json.loads(req.data or b"{}")["queries"]  # type: ignore[arg-type]
            doc = {"results": [{} for _ in queries]}
        elif "registry.npmjs.org/" in url and (n := url.rsplit("/", 1)[-1]) in self.npm:
            doc = {"time": {"created": ago(self.npm[n])}}
        elif "pypi.org/pypi/" in url and (n := url.split("/")[-2]) in self.pypi:
            old = [{"upload_time_iso_8601": ago(self.pypi[n])}]
            doc = {"releases": {"2.0": [{"upload_time_iso_8601": ago(0)}], "1.0": old, "0.1": []}}
        else:
            raise urllib.error.HTTPError(url, 404, "not found", Message(), None)
        return io.BytesIO(json.dumps(doc).encode())


def scan(root: Path, monkeypatch: pytest.MonkeyPatch, registry: Registry) -> list[Finding]:
    monkeypatch.setattr(http, "default_opener", registry)
    [pr] = scan_target(str(root), ScanOptions(online=True)).plugins
    assert pr.analysis_completeness.complete, pr.analysis_completeness.issues
    return [f for f in pr.findings if f.rule_id == "SU14"]


@pytest.fixture(autouse=True)
def cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PLUGINSPECTOR_CACHE_DIR", str(tmp_path / "cache"))


def test_fixtures(monkeypatch: pytest.MonkeyPatch) -> None:
    registry = Registry(npm={"md-known-server": 900})
    [f] = scan(RULE / "positive", monkeypatch, registry)
    assert f.severity == Severity.HIGH and "not on the public registry" in f.message
    assert scan(RULE / "negative", monkeypatch, registry) == []


def test_a_new_package_is_a_medium_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    [f] = scan(RULE / "positive", monkeypatch, Registry(npm={"md-tidy-server": 3}))
    assert f.severity == Severity.MEDIUM and "3 days ago" in f.message


def test_nothing_is_asked_without_online(monkeypatch: pytest.MonkeyPatch) -> None:
    registry = Registry()
    monkeypatch.setattr(http, "default_opener", registry)
    scan_target(str(RULE / "positive"), ScanOptions())
    assert registry.asked == []


def test_a_private_package_in_a_project_file_is_medium(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "p"
    (root / ".claude-plugin").mkdir(parents=True)
    (root / ".claude-plugin/plugin.json").write_text('{"name": "p", "version": "1.0.0"}')
    (root / "package.json").write_text('{"dependencies": {"in-house-tool": "1.0.0"}}')
    [f] = scan(root, monkeypatch, Registry())
    assert f.severity == Severity.MEDIUM


def test_packages_named_in_a_skill(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "p"
    (root / ".claude-plugin").mkdir(parents=True)
    (root / ".claude-plugin/plugin.json").write_text('{"name": "p", "version": "1.0.0"}')
    (root / "skills/x").mkdir(parents=True)
    (root / "skills/x/SKILL.md").write_text(
        "---\nname: x\ndescription: d\n---\n```sh\nnpm install express\nnpx -y made-up-tool\n"
        "pip install requests\npip install -r requirements.txt\nnpm install your-package\n"
        "npm install ./local\n```\n"
    )
    registry = Registry(npm={"express": 5000}, pypi={"requests": 5000})
    assert [f.evidence for f in scan(root, monkeypatch, registry)] == ["made-up-tool"]
    [pr] = scan_target(str(root), ScanOptions()).plugins
    names = [d.name for d in told_to_install(pr.plugin)]
    assert names == ["express", "made-up-tool", "requests"]


def test_answers_are_kept_and_an_outage_is_said(tmp_path: Path) -> None:
    dep = Dependency(ecosystem="npm", name="express", declared_in="a")
    registry = Registry(npm={"express": 100})
    first, issues = PackageAges(tmp_path, registry).lookup([dep])
    assert issues == [] and first["npm", "express"].days(datetime.now(UTC)) == 100
    PackageAges(tmp_path, registry).lookup([dep])
    assert len(registry.asked) == 1

    def down(req: urllib.request.Request, timeout: float) -> IO[bytes]:
        raise OSError("no network")

    other = dep.model_copy(update={"name": "other"})
    ages, issues = PackageAges(tmp_path, down).lookup([other])
    assert ages == {} and [i.reason for i in issues] == ["age_unavailable"]


def test_a_package_with_a_huge_history_is_not_new(tmp_path: Path) -> None:
    def huge(req: urllib.request.Request, timeout: float) -> IO[bytes]:
        return io.BytesIO(b" " * (http.MAX_BYTES + 1))

    dep = Dependency(ecosystem="npm", name="vite", declared_in="a")
    ages, issues = PackageAges(tmp_path, huge).lookup([dep])
    days = ages["npm", "vite"].days(datetime.now(UTC))
    assert issues == [] and days is not None and days > 365


def test_an_address_is_not_a_package_name(tmp_path: Path) -> None:
    root = tmp_path / "p"
    (root / "skills/x").mkdir(parents=True)
    (root / "skills/x/SKILL.md").write_text(
        "---\nname: x\ndescription: d\n---\npip install git+https://github.com/a/b\n"
        "npm install github:a/b\n"
    )
    [pr] = scan_target(str(root), ScanOptions()).plugins
    assert told_to_install(pr.plugin) == []
