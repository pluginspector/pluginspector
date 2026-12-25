"""The AI-BOM: a CycloneDX 1.6 listing of a plugin's components, MCP servers, dependencies."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from pathlib import Path

import pytest
from click.testing import CliRunner
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from hypothesis import given
from hypothesis import strategies as st

from pluginspector import __version__
from pluginspector.cli import main
from pluginspector.engine import ScanOptions, scan_target
from pluginspector.models import Dependency, DependencyReport, Report
from pluginspector.report.aibom import _url, to_aibom

TESTS = Path(__file__).resolve().parents[1]
FIXTURES = TESTS / "fixtures" / "plugins"
GOLDEN = TESTS / "golden"
CASES = [
    "bob-basic",
    "claude-basic",
    "codex-basic",
    "copilot-legacy",
    "copilot-portable",
    "gemini-basic",
    "multi-client",
]
VALIDATOR = JsonStrictValidator(SchemaVersion.V1_6)
SHA512 = hashlib.sha512(b"left-pad").digest()


def _valid(text: str) -> dict:
    error = VALIDATOR.validate_str(text)
    assert error is None, error
    return json.loads(text)


def _plugin(tmp_path: Path) -> Path:
    root = tmp_path / "p"
    (root / ".claude-plugin").mkdir(parents=True)
    (root / ".claude-plugin/plugin.json").write_text('{"name": "bom", "version": "2.0.0"}')
    servers = {
        "local": {"command": "node", "args": ["${CLAUDE_PLUGIN_ROOT}/server.js"]},
        "remote": {"type": "http", "url": "https://mcp.example.invalid/v1"},
    }
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": servers}))
    (root / "server.js").write_text("console.log('hi')\n")
    (root / "skills/a").mkdir(parents=True)
    (root / "skills/a/SKILL.md").write_text("---\nname: a\ndescription: d\n---\nbody\n")
    (root / "package.json").write_text(
        json.dumps({"name": "bom", "version": "2.0.0", "dependencies": {"left-pad": "1.3.0"}})
    )
    lock = {
        "name": "bom",
        "version": "2.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "bom", "version": "2.0.0", "dependencies": {"left-pad": "1.3.0"}},
            "node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
                "integrity": "sha512-" + base64.b64encode(SHA512).decode(),
            },
        },
    }
    (root / "package-lock.json").write_text(json.dumps(lock))
    return root


def test_aibom_lists_components_services_dependencies(tmp_path: Path) -> None:
    report = scan_target(str(_plugin(tmp_path)), ScanOptions())
    bom = _valid(to_aibom(report))
    plugin = bom["metadata"]["component"]
    assert (plugin["type"], plugin["name"], plugin["version"]) == ("application", "bom", "2.0.0")
    props = {p["name"]: p["value"] for p in plugin["properties"]}
    assert props["pluginspector:verdict"] == report.plugins[0].risk_assessment.verdict.value
    services = {s["name"]: s for s in bom["services"]}
    assert set(services) == {"local", "remote"}
    assert services["remote"]["endpoints"] == ["https://mcp.example.invalid/v1"]
    libs = [c for c in bom["components"] if c["type"] == "library"]
    left = next(c for c in libs if c["name"] == "left-pad")
    assert left["purl"] == "pkg:npm/left-pad@1.3.0"
    assert left["hashes"] == [{"alg": "SHA-512", "content": SHA512.hex()}]
    files = {c["name"]: c for c in plugin.get("components", []) if c["type"] == "file"}
    sha = {f.path: f.sha256 for f in report.plugins[0].plugin.files}
    skill = next(c for c in files.values() if "skills/a/SKILL.md" in json.dumps(c))
    assert skill["hashes"] == [{"alg": "SHA-256", "content": sha["skills/a/SKILL.md"]}]
    graph = {d["ref"]: d.get("dependsOn", []) for d in bom["dependencies"]}
    assert left["bom-ref"] in graph[plugin["bom-ref"]]
    assert services["local"]["bom-ref"] in graph[plugin["bom-ref"]]


def _with_deps(report: Report, deps: list[Dependency]) -> Report:
    report.plugins[0].dependencies = DependencyReport(dependencies=deps, check="skipped")
    return report


def test_aibom_odd_dependencies() -> None:
    report = _with_deps(
        scan_target(str(FIXTURES / "claude-basic"), ScanOptions()),
        [
            Dependency(
                ecosystem="npm",
                name="gitdep",
                source="git",
                location="git+ssh://git@github.com/x/y.git",
                declared_in="package.json",
            ),
            Dependency(
                ecosystem="npm", name="@scope/pkg", version="1.0.0", declared_in="package.json"
            ),
            Dependency(
                ecosystem="npm",
                name="sri",
                version="2.0.0",
                integrity="sha512-" + base64.b64encode(SHA512).decode(),
                declared_in="package-lock.json",
            ),
            Dependency(
                ecosystem="npm",
                name="md5",
                version="1.0.0",
                integrity="md5-AAAAAAAAAAAAAAAAAAAAAA==",
                declared_in="package-lock.json",
            ),
            Dependency(
                ecosystem="PyPI", name="Foo_Bar.baz", version="1.2", declared_in="requirements.txt"
            ),
            Dependency(
                ecosystem="npm",
                name="weird",
                source="url",
                location="not a url at all",
                declared_in="package.json",
            ),
        ],
    )
    bom = _valid(to_aibom(report))
    libs = {c["name"]: c for c in bom["components"] if c["type"] == "library"}
    assert "purl" not in libs["gitdep"]
    assert libs["gitdep"]["externalReferences"] == [
        {"type": "vcs", "url": "git+ssh://git@github.com/x/y.git"}
    ]
    assert libs["@scope/pkg"]["purl"] == "pkg:npm/%40scope/pkg@1.0.0"
    assert libs["sri"]["hashes"] == [{"alg": "SHA-512", "content": SHA512.hex()}]
    assert len(libs["sri"]["hashes"][0]["content"]) == 128
    assert "hashes" not in libs["md5"]
    assert libs["Foo_Bar.baz"]["purl"] == "pkg:pypi/foo-bar-baz@1.2"
    assert "externalReferences" not in libs["weird"]


def test_aibom_several_plugins_have_unique_refs() -> None:
    report = scan_target(str(FIXTURES), ScanOptions(recursive=True))
    report.plugins.append(report.plugins[0].model_copy(deep=True))  # same name twice
    bom = _valid(to_aibom(report))
    refs: list[str] = []

    def walk(items: list[dict]) -> None:
        for c in items:
            refs.append(c["bom-ref"])
            walk(c.get("components", []))

    walk(bom["components"])
    refs += [s["bom-ref"] for s in bom.get("services", [])]
    assert len(refs) == len(set(refs))
    assert bom["metadata"]["component"]["name"] == str(FIXTURES)


def test_aibom_is_deterministic() -> None:
    report = scan_target(str(FIXTURES / "multi-client"), ScanOptions())
    assert to_aibom(report) == to_aibom(report)


def _normalize(text: str, root: Path) -> str:
    # Only the tool's own version: fixture plugins can share the version number.
    text = text.replace(str(root), "<root>")
    text = text.replace(
        f'"name": "pluginspector",\n          "version": "{__version__}"',
        '"name": "pluginspector",\n          "version": "<version>"',
    )
    text = re.sub(r'"serialNumber": "urn:uuid:[0-9a-f-]+"', '"serialNumber": "<serial>"', text)
    return re.sub(r'"timestamp": "[^"]+"', '"timestamp": "<time>"', text)


@pytest.mark.parametrize("case", CASES)
def test_aibom_validates_and_matches_golden(case: str) -> None:
    root = FIXTURES / case
    result = CliRunner().invoke(main, ["scan", str(root), "--format", "aibom"])
    _valid(result.stdout)
    got = _normalize(result.stdout, root)
    golden = GOLDEN / f"{case}.cdx.json"
    if os.environ.get("PLUGINSPECTOR_UPDATE_GOLDEN") == "1":
        golden.write_text(got, encoding="utf-8")
    assert got == golden.read_text(encoding="utf-8")


def test_cli_report_aibom(tmp_path: Path) -> None:
    out = tmp_path / "bom.cdx.json"
    r = CliRunner().invoke(
        main, ["scan", str(FIXTURES / "claude-basic"), "--report", f"aibom={out}"]
    )
    assert r.exit_code in (0, 1), r.output
    assert json.loads(out.read_text())["bomFormat"] == "CycloneDX"


def _iri_valid(url: str) -> bool:
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": "x",
                "externalReferences": [{"type": "vcs", "url": url}],
            }
        ],
    }
    return VALIDATOR.validate_str(json.dumps(bom)) is None


@pytest.mark.parametrize(
    "url",
    [
        "http://[::1/mcp",  # unclosed IPv6 literal: urlsplit raises
        "http://[::1]:8080/mcp",  # well-formed, but the CycloneDX validator refuses IPv6
        "git+ssh://git@x.invalid:org/repo.git",  # scp-style git dependency
        "https://x.invalid/%zz",
        "https://x.invalid/<a>",
        'https://x.invalid/"q"',
        "https://x.invalid/a b",
        "no-scheme/path",
        "https://@@",
        "https://x.invalid/##",
        "https://a@b@x.invalid/",
    ],
)
def test_url_refuses_what_the_schema_refuses(url: str) -> None:
    assert _url(url) is None


@pytest.mark.parametrize(
    "url",
    ["https://x.invalid/pkg.tgz", "git+https://x.invalid/org/repo.git#v1"],
)
def test_url_keeps_valid_urls(url: str) -> None:
    assert _url(url) == url
    assert _iri_valid(url)


_URLISH = st.text(
    alphabet=st.sampled_from(list("ahs:/.?#[]@!$&'()*+,;=%-_~09AF <>\\\"{}|^`é\u200f\ufffe")),
    max_size=40,
).map(lambda rest: "https://" + rest)


@given(_URLISH)
def test_every_url_kept_validates(url: str) -> None:
    kept = _url(url)
    assert kept is None or _iri_valid(kept)
