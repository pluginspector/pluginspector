"""`pluginspector setup`: the list is complete, the questions do what they say, and nobody's
settings change a scan without a word."""

from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Any

import click
import pytest
import yaml
from click.testing import CliRunner, Result

from pluginspector import guide
from pluginspector.cli import main
from pluginspector.features import Machine, features
from pluginspector.llm.config import load_providers
from pluginspector.settings import KEYS, load_settings, save_settings, settings_path

REPO = Path(__file__).parents[2]
SAMPLE = REPO / "examples/marketplace-intake/sample/v1"


@pytest.fixture(autouse=True)
def config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "config"))
    return settings_path()


@pytest.fixture
def plugin(tmp_path: Path) -> Path:
    root = tmp_path / "hello"
    (root / ".claude-plugin").mkdir(parents=True)
    (root / ".claude-plugin/plugin.json").write_text('{"name": "hello", "version": "1.0.0"}')
    return root


def run(*args: str, answers: list[str] | None = None) -> Result:
    text = "\n".join(answers) + "\n" if answers else None
    return CliRunner().invoke(main, list(args), input=text)


@pytest.fixture
def terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(guide, "interactive", lambda: True)


# --- the list is complete ------------------------------------------------------------------
def covered() -> set[str]:
    return {c for f in features() for c in f.covers}


def test_every_scan_option_is_listed() -> None:
    options = {
        "scan " + max(p.opts, key=len)
        for p in main.commands["scan"].params
        if isinstance(p, click.Option) and not p.hidden
    }
    assert options - covered() == set()


def test_every_command_is_listed() -> None:
    names = {f"cmd:{n}" for n, c in main.commands.items() if not c.hidden}
    assert names - covered() - {"cmd:scan", "cmd:setup"} == set()


def test_every_ai_service_is_listed() -> None:
    assert {f"provider:{n}" for n in load_providers()} - covered() == set()


def test_every_variable_is_listed() -> None:
    names: set[str] = set()
    for folder in ("python/src", "ts/packages/npm-cli/src"):
        for path in (REPO / folder).rglob("*.[pt][ys]"):
            names |= set(re.findall(r"PLUGINSPECTOR_[A-Z_]+", path.read_text(encoding="utf-8")))
    names -= {"PLUGINSPECTOR_ARGS"}  # GitLab's name for the options of a scan
    assert {f"env:{n}" for n in names} - covered() == set()


def test_every_action_input_is_listed() -> None:
    action = yaml.safe_load((REPO / "ts/packages/action/action.yml").read_text(encoding="utf-8"))
    assert {f"action:{n}" for n in action["inputs"]} - covered() == set()


def test_the_list_names_nothing_that_does_not_exist() -> None:
    options = {o for p in main.commands["scan"].params for o in p.opts}
    for f in features():
        for c in f.covers:
            if c.startswith("scan --"):
                assert c.removeprefix("scan ") in options, c
            if c.startswith("cmd:"):
                assert c.removeprefix("cmd:") in main.commands, c
        for word in f.use.split():
            assert not word.startswith("--llm") or word in options, f.use


def test_the_list_says_what_is_missing_and_shows_no_secret(tmp_path: Path) -> None:
    env = {"OPENAI_API_KEY": "sk-very-secret"}
    machine = Machine(env, tmp_path, {}, lambda n: None, lambda n: False, lambda p: False)
    states = {f.title: f.state(machine) for f in features()}
    assert states["OpenAI, over the API"].kind == "ready"
    assert states["Google Gemini, over the API"].kind == "needs"
    assert "very-secret" not in "".join(s.note for s in states.values())


def test_the_checks_start_no_program(monkeypatch: pytest.MonkeyPatch) -> None:
    def no(*a: Any, **k: Any) -> None:
        raise AssertionError("a program was started")

    monkeypatch.setattr("subprocess.Popen.__init__", no)
    assert run("setup", "--list").exit_code == 0


@pytest.mark.parametrize("args", [("setup",), ("--setup",), ("setup", "--list")])
def test_without_a_terminal_it_lists_and_changes_nothing(args: tuple[str, ...]) -> None:
    r = run(*args)
    assert r.exit_code == 0, r.output
    for group in {f.group for f in features()}:
        assert group in r.output
    assert not settings_path().exists()


# --- the questions -------------------------------------------------------------------------
ENTER = ""


def test_enter_all_the_way_is_safe(terminal: None, tmp_path: Path) -> None:
    r = run("setup", str(tmp_path), answers=["any", *[ENTER] * 9])
    assert r.exit_code == 0, r.output
    assert load_settings() == {}
    assert not (tmp_path / ".github").exists()


def test_choices_are_saved_and_files_written(terminal: None, tmp_path: Path) -> None:
    root = shutil.copytree(SAMPLE, tmp_path / "market")
    answers = ["nope", "claude, bob", "2", "n", "2", "n", "1", "2"]
    answers += ["2", "y", "medium", "y", "n", "y", "y"]
    r = run("setup", str(root), answers=answers)
    assert r.exit_code == 0, r.output
    assert "Not a client: nope" in r.output
    want = {"platform": "claude,bob", "fail-on": "high", "details": True, "online": True}
    assert load_settings() == want
    workflow = (root / ".github/workflows/pluginspector-intake.yml").read_text(encoding="utf-8")
    assert "fail-on: medium" in workflow
    assert "args: --online" in workflow
    assert "fail-on-incomplete" not in workflow
    yaml.safe_load(workflow)
    assert "mcp" in r.output.split("Next:")[1]


def test_saying_no_at_the_end_changes_nothing(terminal: None, tmp_path: Path) -> None:
    r = run("setup", str(tmp_path), answers=["claude", "2", "y", "2", "y", "1", "2", "2"]
            + ["n", "high", "y", "y", "n", "n"])  # fmt: skip
    assert r.exit_code == 0, r.output
    assert "Nothing was changed" in r.output
    assert not settings_path().exists()
    assert not (tmp_path / ".github").exists()


def test_the_ai_review_is_explained_but_never_saved(terminal: None, tmp_path: Path) -> None:
    r = run("setup", str(tmp_path), answers=["any", "1", "n", "1", "2", "1", "1", "n", "y"])
    assert r.exit_code == 0, r.output
    assert "--llm-provider" in r.output.split("Next:")[1]
    assert "llm" not in settings_path().read_text(encoding="utf-8")
    assert not any("llm" in p for p, _ in KEYS.values())


# --- the settings --------------------------------------------------------------------------
def test_a_scan_uses_the_settings_and_says_so(plugin: Path) -> None:
    save_settings({"platform": "bob", "details": True})
    r = run(str(plugin), "--format", "json")
    assert "Using your settings: --platform bob --details" in r.stderr
    assert '"bob"' in r.stdout
    assert r.stdout.lstrip().startswith("{")


@pytest.mark.parametrize("args", [("--no-settings", "scan"), ("--no-settings",)])
def test_a_scan_without_the_settings(plugin: Path, args: tuple[str, ...]) -> None:
    save_settings({"platform": "bob"})
    r = run(*args, str(plugin), "--format", "json")
    assert r.exit_code == 0, r.output
    assert "Using your settings" not in r.stderr
    assert '"bob"' not in r.stdout


def test_the_variable_turns_them_off(plugin: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    save_settings({"platform": "bob"})
    monkeypatch.setenv("PLUGINSPECTOR_NO_SETTINGS", "1")
    assert "Using your settings" not in run(str(plugin)).stderr


def test_a_typed_value_wins(plugin: Path) -> None:
    save_settings({"platform": "bob"})
    r = run(str(plugin), "--platform", "codex", "--format", "json")
    assert '"codex"' in r.stdout
    assert '"bob"' not in r.stdout


@pytest.mark.parametrize(
    "text",
    ["llm-provider: openai", "online: maybe", "- a", "{", "platform: nope", "fail-on: never"],
)
def test_a_broken_file_is_an_error_not_a_guess(plugin: Path, config: Path, text: str) -> None:
    config.parent.mkdir(parents=True)
    config.write_text(text)
    r = run(str(plugin))
    assert r.exit_code == 2, r.output
    assert run("setup", "--reset").exit_code == 0
    assert run(str(plugin)).exit_code == 0


def test_settings_in_a_scanned_plugin_are_not_read(plugin: Path) -> None:
    for rel in (
        "settings.yaml",
        "pluginspector/settings.yaml",
        ".config/pluginspector/settings.yaml",
    ):  # noqa: E501
        (plugin / rel).parent.mkdir(parents=True, exist_ok=True)
        (plugin / rel).write_text("platform: bob\n")
    r = run(str(plugin), "--format", "json")
    assert "Using your settings" not in r.stderr


# --- init for other systems ----------------------------------------------------------------
def test_init_gitlab(tmp_path: Path) -> None:
    r = run("init", "--ci", "gitlab", "--online", str(tmp_path))
    assert r.exit_code == 0, r.output
    doc = yaml.safe_load((tmp_path / ".gitlab-ci.yml").read_text(encoding="utf-8"))
    assert doc["pluginspector"]["variables"]["PLUGINSPECTOR_ARGS"] == "--fail-on high --online"
    assert doc["include"][0]["remote"].endswith("/ci/gitlab/pluginspector.gitlab-ci.yml")
    assert (REPO / "ci/gitlab/pluginspector.gitlab-ci.yml").is_file()


def test_init_pre_commit(tmp_path: Path) -> None:
    run("init", "--ci", "pre-commit", "--fail-on", "medium", str(tmp_path))
    doc = yaml.safe_load((tmp_path / ".pre-commit-config.yaml").read_text(encoding="utf-8"))
    [hook] = doc["repos"][0]["hooks"]
    assert hook == {"id": "pluginspector", "args": [".", "--fail-on", "medium"]}


@pytest.mark.parametrize("system", ["gitlab", "pre-commit"])
def test_init_shows_what_to_add_to_a_file_that_is_there(tmp_path: Path, system: str) -> None:
    name = {"gitlab": ".gitlab-ci.yml", "pre-commit": ".pre-commit-config.yaml"}[system]
    (tmp_path / name).write_text("mine: 1\n")
    r = run("init", "--ci", system, str(tmp_path))
    assert (tmp_path / name).read_text() == "mine: 1\n"
    assert "Add this to it" in r.output
    assert "github.com/pluginspector" in r.output or "githubusercontent.com" in r.output


# --- the badge -----------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("url", "repo"),
    [
        ("https://github.com/acme/hello.git", "acme/hello"),
        ("https://github.com/acme/hello.world", "acme/hello.world"),
        ("https://user:secret@github.com/acme/hello.git", "acme/hello"),
        ("git@github.com:acme/hello.git", "acme/hello"),
        ("ssh://git@github.com/acme/hello.git", "acme/hello"),
        ("https://gitlab.com/acme/hello.git", None),
        ("https://github.com.evil.invalid/acme/hello.git", None),
        ("https://github.com/acme/hello)](https://evil.invalid", None),
    ],
)
def test_init_shows_the_badge(plugin: Path, url: str, repo: str | None) -> None:
    (plugin / ".git").mkdir()
    other = '[remote "fork"]\n\turl = https://github.com/someone/else.git\n'
    (plugin / ".git/config").write_text(
        f'{other}[remote "origin"]\n\turl = {url}\n[branch "main"]\n'
    )
    r = run("init", str(plugin))
    assert r.exit_code == 0, r.output
    name = repo or "OWNER/REPO"
    badge = f"https://github.com/{name}/actions/workflows/pluginspector.yml/badge.svg"
    assert (
        f"[![pluginspector]({badge})](https://github.com/pluginspector/pluginspector)" in r.output
    )
    assert ("your own names" in r.output) is (repo is None)
    assert "secret" not in r.output
    assert "evil" not in r.output
    assert (plugin / ".github/workflows/pluginspector.yml").is_file()  # what the badge is about


def test_a_marketplace_gets_no_badge(tmp_path: Path) -> None:
    root = shutil.copytree(SAMPLE, tmp_path / "market")
    assert "badge.svg" not in run("init", "--marketplace", str(root)).output
