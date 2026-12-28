"""The release workflow: pinned actions, gated publishing, signed artifacts, minimal permissions."""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((REPO / ".github" / "workflows").glob("*.yml"))
RELEASE = REPO / ".github" / "workflows" / "release.yml"
PUBLISH_JOBS = ["pypi", "npm", "image", "homebrew", "vscode-marketplace", "open-vsx", "action-repo"]
OPTIONAL = {
    "homebrew": "HOMEBREW_TAP_TOKEN",
    "vscode-marketplace": "VSCE_PAT",
    "open-vsx": "OVSX_PAT",
    "action-repo": "ACTION_REPO_TOKEN",
}


def _load(path: Path) -> dict[Any, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _on(wf: dict[Any, Any]) -> Any:
    return wf.get("on", wf.get(True))  # YAML 1.1 reads a bare `on` key as True


def _steps(wf: dict[Any, Any]) -> list[dict[str, Any]]:
    return [s for job in wf["jobs"].values() for s in job.get("steps", [])]


@pytest.mark.parametrize("path", WORKFLOWS, ids=[p.name for p in WORKFLOWS])
def test_every_action_pinned_by_sha(path: Path) -> None:
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"\s*(?:-\s+)?uses:\s*(\S+)(.*)$", line)
        if not m or m.group(1).startswith("./"):
            continue
        assert re.search(r"@([0-9a-f]{40}|[0-9a-f]{64})$", m.group(1)), line
        assert re.match(r"\s+# v\d", m.group(2)), line


def test_publish_jobs_have_environments() -> None:
    jobs = _load(RELEASE)["jobs"]
    for name in PUBLISH_JOBS:
        assert name in jobs, name
        assert jobs[name].get("environment"), name


def test_the_registry_listing_is_published_after_npm_without_a_token() -> None:
    call = _load(RELEASE)["jobs"]["mcp-registry"]
    assert call["needs"] == "npm"
    wf = _load(REPO / call["uses"])
    publish = wf["jobs"]["publish"]
    assert publish["environment"] == "mcp-registry"
    assert publish["permissions"] == {"contents": "read", "id-token": "write"}
    assert "secrets." not in yaml.safe_dump(wf)
    assert "sha256sum -c" in yaml.safe_dump(wf["jobs"]["validate"])


def test_optional_publish_jobs_skip_without_secret() -> None:
    jobs = _load(RELEASE)["jobs"]
    for name, secret in OPTIONAL.items():
        steps = jobs[name]["steps"]
        gates = [i for i, s in enumerate(steps) if s.get("id") == "gate"]
        assert len(gates) == 1, name
        gate = steps[gates[0]]
        assert gate["env"][secret] == f"${{{{ secrets.{secret} }}}}", name
        assert f'-z "${secret}"' in gate["run"], name
        assert f"::notice::{secret} not set" in gate["run"], name
        assert "exit 0" in gate["run"], name
        for step in steps[: gates[0]]:
            assert "secrets." not in yaml.safe_dump(step), (name, step.get("name"))
        for step in steps[gates[0] + 1 :]:
            assert step.get("if") == "steps.gate.outputs.run == 'true'", (name, step.get("name"))


def test_every_release_asset_is_attested() -> None:
    subjects: list[str] = []
    for path in (RELEASE, REPO / ".github" / "workflows" / "binaries.yml"):
        for step in _steps(_load(path)):
            if str(step.get("uses", "")).startswith("actions/attest-build-provenance@"):
                w = step.get("with", {})
                subjects.append(f"{w.get('subject-path', '')} {w.get('subject-name', '')}")
    joined = "\n".join(subjects)
    for needle in (
        "steps.asset.outputs.name",  # each standalone binary
        "*.whl",
        "*.tar.gz",
        "*.cdx.json",  # the Python SBOM
        "npm-sbom/",  # the npm SBOMs
        ".vsix",
        "env.IMAGE",
    ):
        assert needle in joined, needle


def test_release_only_on_tags() -> None:
    assert _on(_load(RELEASE)) == {"push": {"tags": ["v*"]}}


@pytest.mark.parametrize("path", WORKFLOWS, ids=[p.name for p in WORKFLOWS])
def test_workflow_permissions_minimal(path: Path) -> None:
    wf = _load(path)
    assert wf.get("permissions") == {"contents": "read"}, path.name


def test_wheel_tests_install_the_locked_dev_group() -> None:
    # The suite imports hypothesis, the extras and cyclonedx: pytest alone fails at conftest.
    python = _load(RELEASE)["jobs"]["python"]["steps"]
    step = next(s for s in python if s.get("name") == "Test against the built wheel")
    run = step["run"]
    assert "uv export --only-group dev --frozen --no-emit-project" in run
    assert "--with-requirements" in run
    assert "--no-project" in run and "-py3-none-any.whl" in run
