import io
import json
import re
import urllib.request
from pathlib import Path
from typing import IO, Any

import pytest

from pluginspector.deps import http
from pluginspector.engine import ScanOptions, scan_target
from pluginspector.ingest.errors import IngestError
from pluginspector.ingest.registry import load_servers, plugin_name, server_to_tree

SNAPSHOT = Path(__file__).resolve().parents[1] / "data" / "registry" / "snapshot.json"


def servers() -> list[dict[str, Any]]:
    return [s["server"] for s in json.loads(SNAPSHOT.read_text())["servers"]]


def test_snapshot_api_shape_and_list_shape(tmp_path: Path) -> None:
    api = load_servers(f"registry:{SNAPSHOT}", online=False)
    assert [s["name"] for s in api] == ["io.github.acme/notes", "io.github.acme/weather"]
    flat = tmp_path / "list.json"
    flat.write_text(json.dumps(servers()))
    assert load_servers(f"registry:{flat}", online=False) == api

    report = scan_target(f"registry:{SNAPSHOT}", ScanOptions())
    assert [p.plugin.provenance.source for p in report.plugins] == [
        "registry:io.github.acme/notes@1.4.0",
        "registry:io.github.acme/weather@0.2.0",
    ]
    assert {p.plugin.provenance.kind for p in report.plugins} == {"registry"}


def test_server_to_tree_npm_pypi_oci_remote(tmp_path: Path) -> None:
    notes, weather = servers()
    server_to_tree(notes, tmp_path / "notes")
    mcp = json.loads((tmp_path / "notes" / "mcp.json").read_text())["mcpServers"]
    commands = sorted(" ".join([s["command"], *s["args"]]) for s in mcp.values())
    assert commands == [
        "docker run -i --rm ghcr.io/acme/notes-mcp:1.4.0",
        "npx -y @acme/notes-mcp@1.4.0 --root ./notes",
        "uvx acme-notes-mcp==1.4.0",
    ]
    npm = next(s for s in mcp.values() if s["command"] == "npx")
    assert npm["env"] == {"NOTES_TOKEN": ""}
    manifest = json.loads((tmp_path / "notes" / "plugin.json").read_text())
    assert manifest["name"] == "io.github.acme.notes" and manifest["version"] == "1.4.0"
    assert json.loads((tmp_path / "notes" / "server.json").read_text()) == notes

    server_to_tree(weather, tmp_path / "weather")
    [remote] = json.loads((tmp_path / "weather" / "mcp.json").read_text())["mcpServers"].values()
    assert remote["url"] == "http://weather.example.invalid/mcp"
    assert remote["headers"] == {"X-Api-Key": ""}

    report = scan_target(f"registry:{SNAPSHOT}", ScanOptions())
    by_name = {p.plugin.name: {f.rule_id for f in p.findings} for p in report.plugins}
    assert by_name["io.github.acme.notes"] == set()  # pinned packages, valid manifest
    assert "MC2" in by_name["io.github.acme.weather"]


def test_named_lookup_exact_match(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    notes, _ = servers()
    older = {**notes, "version": "1.3.0"}
    lookalike = {**notes, "name": "io.github.acme/notes-extra", "version": "9.9.9"}
    seen: list[str] = []

    def opener(req: urllib.request.Request, timeout: float) -> IO[bytes]:
        seen.append(req.full_url)
        body = {
            "servers": [
                {"server": older, "_meta": {}},
                {"server": lookalike, "_meta": {}},
                {"server": notes, "_meta": {}},
            ]
        }
        return io.BytesIO(json.dumps(body).encode())

    monkeypatch.setattr(http, "default_opener", opener)
    [server] = load_servers("registry:io.github.acme/notes", online=True)
    assert server["version"] == "1.4.0"
    assert seen == [
        "https://registry.modelcontextprotocol.io/v0/servers?search=io.github.acme%2Fnotes"
    ]


def test_registry_name_needs_online() -> None:
    with pytest.raises(IngestError, match="need --online"):
        load_servers("registry:io.github.acme/notes", online=False)
    with pytest.raises(IngestError, match="not a registry server name or snapshot"):
        load_servers("registry:../etc/passwd", online=True)


def test_plugin_name_fits_the_portable_schema() -> None:
    assert plugin_name("io.github.Acme/My_Server") == "io.github.acme.my-server"
    schema = re.compile(r"^(?!.*(?:--|\.\.))[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")
    for raw in ("a..b/--c", "IO.GitHub.x/y_z", "x/-y-", "o/n.."):
        assert schema.match(plugin_name(raw)), plugin_name(raw)
    assert plugin_name("///") == "server"
