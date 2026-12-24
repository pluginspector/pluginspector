"""The container image: pinned, non-root, and usable on a read-only root with no network."""

import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from pluginspector.deps.osv import OnlineOsv
from pluginspector.engine import ScanOptions, cache_dir, scan_target

REPO = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO / "packaging" / "docker" / "Dockerfile"
PLUGIN = REPO / "plugin"


def _stages(text: str) -> list[list[str]]:
    stages: list[list[str]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.upper().startswith("FROM "):
            stages.append([])
        if stages:
            stages[-1].append(line)
    return stages


def test_dockerfile_rules() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    froms = re.findall(r"^FROM\s+(\S+)", text, re.M)
    assert froms
    for image in froms:
        assert "@sha256:" in image, image
        assert image.startswith("python:3.12-slim@"), image
    for ref in re.findall(r"--from=(\S+)", text):
        if "/" in ref or ":" in ref:
            assert "@sha256:" in ref, ref
    assert not re.search(r"^ADD\s+https?:", text, re.M | re.I)
    final = _stages(text)[-1]
    users = [ln.split()[1] for ln in final if ln.upper().startswith("USER ")]
    assert users, "the final stage sets USER"
    uid = users[-1].split(":")[0]
    assert uid.isdigit() and int(uid) != 0
    assert 'ENTRYPOINT ["pluginspector"]' in text
    # Runtime dependencies come from uv.lock with hashes, never from a fresh resolution.
    assert re.search(r"uv export [^\n]*--frozen", text)
    assert "--require-hashes" in text
    assert re.search(r"pip install [^\n]*--no-deps[^\n]*\.whl", text)
    assert "WORKDIR /scan" in text


def test_cache_dir_env_override(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PLUGINSPECTOR_CACHE_DIR", str(tmp_path / "c"))
    assert cache_dir() == tmp_path / "c"


@pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0, reason="needs permissions that bind the user"
)
def test_scan_survives_unwritable_cache(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        monkeypatch.setenv("PLUGINSPECTOR_CACHE_DIR", str(locked / "cache"))
        OnlineOsv(cache_dir())._store("GHSA-xxxx-xxxx-xxxx", {"id": "GHSA-xxxx-xxxx-xxxx"})
        report = scan_target(str(PLUGIN), ScanOptions())
        assert report.plugins
        assert not (locked / "cache").exists()
    finally:
        locked.chmod(stat.S_IRWXU)


def _engine() -> str | None:
    return shutil.which("docker") or shutil.which("podman")


@pytest.mark.container
@pytest.mark.skipif(_engine() is None, reason="needs docker or podman")
def test_image_scans_read_only() -> None:
    engine = _engine()
    assert engine is not None
    tag = os.environ.get("PLUGINSPECTOR_IMAGE", "pluginspector:test")
    if "PLUGINSPECTOR_IMAGE" not in os.environ:
        subprocess.run(  # noqa: S603 - fixed arguments
            [engine, "build", "-f", str(DOCKERFILE), "-t", tag, str(REPO)], check=True
        )
    base = [engine, "run", "--rm", "--read-only", "--network", "none", "--tmpfs", "/tmp"]
    scan = subprocess.run(  # noqa: S603 - fixed arguments
        [*base, "-v", f"{PLUGIN}:/scan:ro", tag, "scan", "/scan", "--format", "json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert scan.returncode == 0, scan.stderr
    verdicts = {p["risk_assessment"]["verdict"] for p in json.loads(scan.stdout)["plugins"]}
    assert verdicts == {"SAFE"}
    uid = subprocess.run(  # noqa: S603 - fixed arguments
        [*base, "--entrypoint", "id", tag, "-u"], capture_output=True, text=True, check=True
    )
    assert uid.stdout.strip() != "0"
