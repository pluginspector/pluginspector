"""The GitLab CI template and the pre-commit hook run commands the CLI accepts."""

import re
import shlex
import shutil
import tomllib
from pathlib import Path
from typing import Any

import yaml
from click.testing import CliRunner

from pluginspector import __version__
from pluginspector.cli import main

REPO = Path(__file__).resolve().parents[2]
PLUGIN = Path(__file__).resolve().parent / "fixtures" / "plugins" / "claude-basic"


def _expand(line: str, variables: dict[str, str]) -> str:
    return re.sub(r"\$\{(\w+)\}|\$(\w+)", lambda m: variables[m.group(1) or m.group(2)], line)


def test_gitlab_template_command_is_valid(tmp_path: Path, monkeypatch: Any) -> None:
    doc = yaml.safe_load((REPO / "ci" / "gitlab" / "pluginspector.gitlab-ci.yml").read_text())
    job = doc["pluginspector"]
    variables = dict(job["variables"])
    assert variables["PLUGINSPECTOR_VERSION"] == __version__
    assert any(f"pluginspector=={'${PLUGINSPECTOR_VERSION}'}" in s for s in job["script"])
    [line] = [s for s in job["script"] if s.startswith("pluginspector scan")]
    shutil.copytree(PLUGIN, tmp_path / "plugin")
    monkeypatch.chdir(tmp_path)
    variables["PLUGINSPECTOR_TARGET"] = "plugin"
    argv = shlex.split(_expand(line, variables))
    r = CliRunner().invoke(main, argv[1:])
    assert r.exit_code in (0, 1), r.output
    for name in job["artifacts"]["paths"]:
        assert (tmp_path / name).is_file(), name
    assert job["artifacts"]["when"] == "always"


def test_pre_commit_hook(tmp_path: Path, monkeypatch: Any) -> None:
    [hook] = yaml.safe_load((REPO / ".pre-commit-hooks.yaml").read_text())
    assert hook["id"] == "pluginspector"
    assert hook["language"] == "python"
    assert hook["pass_filenames"] is False and hook["always_run"] is True
    shutil.copytree(PLUGIN, tmp_path / "plugin")
    monkeypatch.chdir(tmp_path / "plugin")
    argv = [*shlex.split(hook["entry"]), *hook["args"]]
    assert argv[0] == "pluginspector"
    r = CliRunner().invoke(main, argv[1:])
    assert r.exit_code == 0, r.output


def test_root_shim_depends_on_current_version() -> None:
    doc = tomllib.loads((REPO / "pyproject.toml").read_text())
    assert doc["project"]["dependencies"] == [f"pluginspector=={__version__}"]
    # The shim must not turn the repository into a uv workspace around python/.
    assert "uv" not in doc.get("tool", {})


def test_action_manifest_is_valid_yaml() -> None:
    """The runner parses action.yml as YAML: an unquoted `key: value` in a description breaks it."""
    root = Path(__file__).resolve().parents[2]
    doc = yaml.safe_load((root / "ts" / "packages" / "action" / "action.yml").read_text())
    assert isinstance(doc, dict)
    assert doc["runs"] == {"using": "node24", "main": "dist/main.js"}
    for name, spec in doc["inputs"].items():
        assert isinstance(spec["description"], str), name
    for name, spec in doc["outputs"].items():
        assert isinstance(spec["description"], str), name
