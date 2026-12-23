import io
import json
import urllib.request
from pathlib import Path
from typing import IO, Any

import pytest

from pluginspector import __version__
from pluginspector.deps import http
from pluginspector.deps.osv import OnlineOsv
from pluginspector.engine import ScanOptions, scan_target
from pluginspector.models import Dependency

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "rules"
DATA = Path(__file__).resolve().parents[1] / "data" / "osv" / "PyPI"
LODASH = Dependency(
    ecosystem="npm", name="lodash", version="4.17.20", declared_in="package-lock.json"
)
RECORD = {
    "id": "GHSA-35jh-r3h4-6jhm",
    "summary": "Command Injection in lodash",
    "database_specific": {"severity": "HIGH"},
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "lodash"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
        }
    ],
}


class FakeOpener:
    def __init__(self) -> None:
        self.calls: list[urllib.request.Request] = []

    def __call__(self, req: urllib.request.Request, timeout: float) -> IO[bytes]:
        assert timeout == 10
        self.calls.append(req)
        assert req.get_header("User-agent") == f"pluginspector/{__version__}"
        url = req.full_url
        if url == "https://api.osv.dev/v1/querybatch":
            body = json.loads(req.data or b"{}")  # type: ignore[arg-type]
            assert body["queries"] == [
                {"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.20"}
            ]
            out: Any = {"results": [{"vulns": [{"id": "GHSA-35jh-r3h4-6jhm"}]}]}
        elif url == "https://api.osv.dev/v1/vulns/GHSA-35jh-r3h4-6jhm":
            out = RECORD
        else:
            raise AssertionError(url)
        return io.BytesIO(json.dumps(out).encode())


def test_online_batch_and_details(tmp_path: Path) -> None:
    opener = FakeOpener()
    osv = OnlineOsv(tmp_path, opener=opener)
    vulns, issues = osv.lookup([LODASH])
    assert issues == []
    [v] = vulns[LODASH.key]
    assert v.id == "GHSA-35jh-r3h4-6jhm" and v.fixed == ["4.17.21"]
    assert len(opener.calls) == 2
    assert (tmp_path / "osv" / "GHSA-35jh-r3h4-6jhm.json").is_file()
    vulns2, _ = OnlineOsv(tmp_path, opener=opener).lookup([LODASH])
    assert vulns2 == vulns
    assert len(opener.calls) == 3  # one more querybatch, details from the cache


def test_online_follows_next_page_token(tmp_path: Path) -> None:
    pages = [
        {"results": [{"vulns": [{"id": "A-1"}], "next_page_token": "t1"}]},
        {"results": [{"vulns": [{"id": "GHSA-35jh-r3h4-6jhm"}]}]},
    ]
    seen: list[Any] = []

    def opener(req: urllib.request.Request, timeout: float) -> IO[bytes]:
        if req.full_url.endswith("/querybatch"):
            seen.append(json.loads(req.data or b"{}"))  # type: ignore[arg-type]
            return io.BytesIO(json.dumps(pages[len(seen) - 1]).encode())
        rid = req.full_url.rsplit("/", 1)[1]
        return io.BytesIO(json.dumps({**RECORD, "id": rid}).encode())

    vulns, issues = OnlineOsv(tmp_path, opener=opener).lookup([LODASH])
    assert issues == []
    assert sorted(v.id for v in vulns[LODASH.key]) == ["A-1", "GHSA-35jh-r3h4-6jhm"]
    assert seen[1]["queries"][0]["page_token"] == "t1"


def _timeout(req: urllib.request.Request, timeout: float) -> IO[bytes]:
    raise TimeoutError("timed out")


def test_osv_failure_recorded_not_fatal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vulns, issues = OnlineOsv(tmp_path, opener=_timeout).lookup([LODASH])
    assert vulns == {}
    [issue] = issues
    assert issue.reason == "osv_unavailable" and "timed out" in (issue.detail or "")

    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setattr(http, "default_opener", _timeout)
    report = scan_target(str(FIX / "SU2" / "positive"), ScanOptions(online=True))
    [pr] = report.plugins
    assert any(f.rule_id == "SU2" for f in pr.findings)
    assert any(i.reason == "osv_unavailable" for i in pr.analysis_completeness.issues)
    assert pr.dependencies is not None and pr.dependencies.check == "online"


def test_http_refuses_other_hosts() -> None:
    with pytest.raises(ValueError):
        http.get_json("https://example.invalid/x", opener=_timeout)
    with pytest.raises(ValueError):
        http.get_json("http://api.osv.dev/v1/vulns/X", opener=_timeout)
    with pytest.raises(ValueError):
        http.get_json("https://api.osv.dev.example.invalid/v1", opener=_timeout)


def test_http_caps_response_size() -> None:
    def big(req: urllib.request.Request, timeout: float) -> IO[bytes]:
        return io.BytesIO(b"[" + b"0," * 100 + b"0]")

    with pytest.raises(ValueError, match="too large"):
        http.get_json("https://api.osv.dev/v1/vulns/X", opener=big, max_bytes=50)


def test_http_redirects_stay_on_allowed_hosts() -> None:
    handler = http.SafeRedirect()
    req = urllib.request.Request("https://api.osv.dev/v1/vulns/X")
    with pytest.raises(ValueError):
        handler.redirect_request(req, io.BytesIO(), 302, "Found", {}, "https://example.invalid/")
