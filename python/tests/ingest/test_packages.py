import base64
import hashlib
import io
import json
import tarfile
import tempfile
import urllib.request
from pathlib import Path
from typing import IO, Any

import pytest

from pluginspector.deps import http
from pluginspector.engine import ScanOptions, scan_target
from pluginspector.ingest.errors import IngestError
from pluginspector.ingest.limits import IngestLimits
from pluginspector.ingest.packages import PackageRef, fetch_package, parse_package_spec
from pluginspector.ingest.target import ingest_target

MANIFEST = json.dumps({"name": "demo", "version": "1.2.3", "description": "A demo plugin."})


def tarball(prefix: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, text in {
            ".claude-plugin/plugin.json": MANIFEST,
            "README.md": "# demo\n",
        }.items():
            data = text.encode()
            info = tarfile.TarInfo(f"{prefix}/{rel}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class Registry:
    """Serves npm and PyPI metadata plus the archives they point at."""

    def __init__(self, *, corrupt: bool = False) -> None:
        self.npm_tgz = tarball("package")
        self.sdist = tarball("demo-1.2.3")
        self.corrupt = corrupt
        self.urls: list[str] = []

    def __call__(self, req: urllib.request.Request, timeout: float) -> IO[bytes]:
        url = req.full_url
        self.urls.append(url)
        sri = "sha512-" + base64.b64encode(hashlib.sha512(self.npm_tgz).digest()).decode()
        npm_tgz = "https://registry.npmjs.org/@acme/demo/-/demo-1.2.3.tgz"
        sdist = "https://files.pythonhosted.org/packages/aa/demo-1.2.3.tar.gz"
        wheel = "https://files.pythonhosted.org/packages/bb/demo-1.2.3-py3-none-any.whl"
        docs: dict[str, Any] = {
            "https://registry.npmjs.org/@acme%2Fdemo": {
                "dist-tags": {"latest": "1.2.3"},
                "versions": {"1.2.3": {"dist": {"tarball": npm_tgz, "integrity": sri}}},
            },
            "https://pypi.org/pypi/demo/json": {
                "info": {"version": "1.2.3"},
                "urls": [
                    {
                        "packagetype": "bdist_wheel",
                        "filename": "demo-1.2.3-py3-none-any.whl",
                        "url": wheel,
                        "digests": {"sha256": "0" * 64},
                    },
                    {
                        "packagetype": "sdist",
                        "filename": "demo-1.2.3.tar.gz",
                        "url": sdist,
                        "digests": {"sha256": hashlib.sha256(self.sdist).hexdigest()},
                    },
                ],
            },
        }
        docs["https://pypi.org/pypi/demo/1.2.3/json"] = docs["https://pypi.org/pypi/demo/json"]
        if url in docs:
            return io.BytesIO(json.dumps(docs[url]).encode())
        if url == npm_tgz:
            return io.BytesIO(self.npm_tgz + (b"x" if self.corrupt else b""))
        if url == sdist:
            return io.BytesIO(self.sdist)
        raise AssertionError(f"unexpected request {url}")


def test_parse_package_spec() -> None:
    assert parse_package_spec("npm:@acme/demo@1.2.3") == PackageRef("npm", "@acme/demo", "1.2.3")
    assert parse_package_spec("npm:left-pad") == PackageRef("npm", "left-pad", None)
    assert parse_package_spec("pypi:demo==1.2.3") == PackageRef("PyPI", "demo", "1.2.3")
    assert parse_package_spec("pypi:demo") == PackageRef("PyPI", "demo", None)
    for bad in ("npm:", "npm:../x", "pypi:a b", "./npm:x", "npm:@acme/demo@1.0/../../x"):
        assert parse_package_spec(bad) is None, bad


def test_npm_spec_fetch_and_extract(tmp_path: Path) -> None:
    reg = Registry()
    prov, issues = fetch_package(
        PackageRef("npm", "@acme/demo", None), tmp_path / "pkg", IngestLimits(), opener=reg
    )
    assert issues == []
    assert prov.kind == "package" and prov.source == "npm:@acme/demo@1.2.3"
    assert prov.sha and prov.sha.startswith("sha512-")
    assert (tmp_path / "pkg" / ".claude-plugin" / "plugin.json").is_file()  # package/ stripped


def test_pypi_prefers_sdist(tmp_path: Path) -> None:
    reg = Registry()
    prov, _ = fetch_package(
        PackageRef("PyPI", "demo", None), tmp_path / "pkg", IngestLimits(), opener=reg
    )
    assert prov.source == "pypi:demo==1.2.3"
    assert not any(u.endswith(".whl") for u in reg.urls)
    assert (tmp_path / "pkg" / "README.md").is_file()


def test_integrity_mismatch_refused(tmp_path: Path) -> None:
    with pytest.raises(IngestError, match="integrity check failed"):
        fetch_package(
            PackageRef("npm", "@acme/demo", "1.2.3"),
            tmp_path / "pkg",
            IngestLimits(),
            opener=Registry(corrupt=True),
        )
    assert not (tmp_path / "pkg").exists()


def test_package_target_needs_online(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(IngestError, match="npm: and pypi: targets need --online"):
        ingest_target("npm:@acme/demo", tmp_path / "w")
    monkeypatch.setattr(http, "default_opener", Registry())
    t = ingest_target("npm:@acme/demo", tmp_path / "w2", online=True)
    assert t.provenance.source == "npm:@acme/demo@1.2.3"
    report = scan_target("pypi:demo==1.2.3", ScanOptions(online=True))
    assert [p.plugin.name for p in report.plugins] == ["demo"]


def test_marketplace_npm_source_followed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(http, "default_opener", Registry())
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    root = tmp_path / "mp"
    (root / ".claude-plugin").mkdir(parents=True)
    doc = {
        "name": "acme",
        "plugins": [
            {
                "name": "demo",
                "source": {"source": "npm", "package": "@acme/demo", "version": "1.2.3"},
            }
        ],
    }
    (root / ".claude-plugin" / "marketplace.json").write_text(json.dumps(doc))
    report = scan_target(str(root), ScanOptions(follow_sources=True, online=True))
    [pr] = report.plugins
    assert pr.plugin.files and pr.analysis_completeness.coverage > 0
    assert report.errors == []
    offline = scan_target(str(root), ScanOptions(follow_sources=True))
    assert any("need --online" in e for e in offline.errors)


def test_hostile_entry_name_stays_in_workdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(http, "default_opener", Registry())
    root = tmp_path / "mp"
    (root / ".claude-plugin").mkdir(parents=True)
    source = {"source": "npm", "package": "@acme/demo", "version": "1.2.3"}
    name = f"pluginspector-escape-{tmp_path.name}"
    doc = {"name": "acme", "plugins": [{"name": f"../../../../{name}", "source": source}]}
    (root / ".claude-plugin" / "marketplace.json").write_text(json.dumps(doc))
    report = scan_target(str(root), ScanOptions(follow_sources=True, online=True))
    assert report.plugins[0].plugin.files
    assert not (Path(tempfile.gettempdir()) / name).exists()
