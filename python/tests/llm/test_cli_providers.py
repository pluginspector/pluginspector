import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from pluginspector.llm.config import LlmOptions, load_providers
from pluginspector.llm.providers.base import ProviderError
from pluginspector.llm.providers.cli import ALLOWED_ENV, CliProvider, extract_json

SCHEMA = {"type": "object", "properties": {"verdict": {"type": "string"}}}


class FakeRunner:
    def __init__(self, outcome: Any) -> None:
        self.outcome = outcome
        self.argv: list[str] = []
        self.kwargs: dict[str, Any] = {}
        self.cwd_was_empty: bool | None = None

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.argv, self.kwargs = argv, kwargs
        self.files = sorted(f.name for f in Path(kwargs["cwd"]).iterdir())
        self.prompt_file = {f.name: f.read_text() for f in Path(kwargs["cwd"]).iterdir()}
        self.cwd_was_empty = not self.files
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def done(stdout: str, code: int = 0, stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess([], code, stdout=stdout, stderr=stderr)


def bob_events(last_message: str | None, *before: dict[str, Any]) -> str:
    """What `bob run --format json` prints: one JSON event per line, the answer in the last one."""
    result: dict[str, Any] = {"type": "result", "status": "success", "stats": {"tool_calls": 1}}
    if last_message is not None:
        result["last_message"] = last_message
    return "".join(json.dumps(e) + "\n" for e in [*before, result])


def provider(name: str, runner: FakeRunner, model: str = "") -> CliProvider:
    spec = load_providers()[name]
    return CliProvider(spec, LlmOptions(provider=name, model=model), runner=runner)


def test_cli_argv_never_contains_prompt(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "do-not-pass")
    monkeypatch.chdir(tmp_path)
    r = FakeRunner(done('{"verdict": "confirmed"}'))
    c = provider("claude-cli", r).complete_json("SYSTEM-TEXT", "USER-TEXT", SCHEMA, 100)
    assert c.data == {"verdict": "confirmed"}
    assert not any("USER-TEXT" in a or "SYSTEM-TEXT" in a for a in r.argv)
    assert "USER-TEXT" in r.kwargs["input"] and "SYSTEM-TEXT" in r.kwargs["input"]
    assert r.argv[:2] == ["claude", "-p"]
    assert r.cwd_was_empty is True
    assert Path(r.kwargs["cwd"]).resolve() != tmp_path.resolve()
    assert not Path(r.kwargs["cwd"]).exists()  # removed afterwards
    assert set(r.kwargs["env"]) <= ALLOWED_ENV | set(load_providers()["claude-cli"].credentials)
    assert "AWS_SECRET_ACCESS_KEY" not in r.kwargs["env"]
    assert r.kwargs["timeout"] == 180.0
    assert c.endpoint == "cli:claude-cli"


def test_cli_model_flag() -> None:
    r = FakeRunner(done("{}"))
    provider("claude-cli", r, "claude-sonnet-5-5").complete_json("s", "u", SCHEMA, 10)
    assert r.argv[-2:] == ["--model", "claude-sonnet-5-5"]


def test_prompt_file_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    r = FakeRunner(done(bob_events('{"verdict": "confirmed"}')))
    c = provider("bob-cli", r, "anything").complete_json("SYS", "USER-TEXT", SCHEMA, 10)
    assert r.files == ["prompt.md"]
    assert "USER-TEXT" in r.prompt_file["prompt.md"]
    assert r.kwargs["input"] == ""  # an inherited stdin that stays open makes bob wait forever
    assert r.argv[:2] == ["bob", "run"] and "--disable-mcp" in r.argv
    assert not any("USER-TEXT" in a for a in r.argv)
    assert "anything" not in r.argv  # bob has no model flag
    assert c.data == {"verdict": "confirmed"}


def test_bob_answer_is_read_from_the_result_event() -> None:
    message = {"type": "message", "role": "assistant", "content": '{"verdict": "draft"}'}
    answer = '```json\n{"verdict": "disputed", "explanation": "' + "long " * 60 + '"}\n```'
    r = FakeRunner(done(bob_events(answer, message)))
    c = provider("bob-cli", r).complete_json("s", "u", SCHEMA, 10)
    assert r.argv[r.argv.index("--format") + 1] == "json"  # the default output wraps long lines
    assert c.data == {"verdict": "disputed", "explanation": "long " * 60}


@pytest.mark.parametrize(
    "stdout",
    [
        bob_events(None),
        bob_events("I could not read the file."),
        bob_events(None, {"type": "error", "message": "The task reached the maximum of 3 turns."}),
        "not json\n[1]\n",
        "",
    ],
)
def test_bob_event_is_never_taken_for_the_answer(stdout: str) -> None:
    with pytest.raises(ProviderError) as exc:
        provider("bob-cli", FakeRunner(done(stdout))).complete_json("s", "u", SCHEMA, 10)
    assert exc.value.reason == "invalid_reply"


def test_bob_gets_its_key_and_keychain_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BOB_API_KEY", "k")
    monkeypatch.setenv("BOB_FORCE_FILE_STORAGE", "true")
    monkeypatch.setenv("BOB_SOMETHING_ELSE", "do-not-pass")
    bob = FakeRunner(done(bob_events("{}")))
    provider("bob-cli", bob).complete_json("s", "u", SCHEMA, 10)
    assert bob.kwargs["env"]["BOB_API_KEY"] == "k"
    assert bob.kwargs["env"]["BOB_FORCE_FILE_STORAGE"] == "true"
    assert "BOB_SOMETHING_ELSE" not in bob.kwargs["env"]
    claude = FakeRunner(done("{}"))
    provider("claude-cli", claude).complete_json("s", "u", SCHEMA, 10)
    assert not any(k.startswith("BOB") for k in claude.kwargs["env"])


def test_extract_json() -> None:
    assert extract_json('note {"a": {"b": 1}} trailing') == {"a": {"b": 1}}
    assert extract_json("no json") is None
    assert extract_json('{"a": "}"}') == {"a": "}"}
    assert extract_json('```json\n{"x": [1, 2]}\n```') == {"x": [1, 2]}
    assert extract_json('{broken {"ok": true}') == {"ok": True}


@pytest.mark.parametrize(
    ("outcome", "reason", "text"),
    [
        (done("", 1, "Error: not logged in\nmore"), "unavailable", "not logged in"),
        (FileNotFoundError("claude"), "unavailable", "install claude"),
        (subprocess.TimeoutExpired(["claude"], 60), "timeout", ""),
        (done("I think it is fine."), "invalid_reply", ""),
    ],
)
def test_cli_failures(outcome: Any, reason: str, text: str) -> None:
    with pytest.raises(ProviderError) as exc:
        provider("claude-cli", FakeRunner(outcome)).complete_json("s", "u", SCHEMA, 10)
    assert exc.value.reason == reason
    assert text in str(exc.value)


@pytest.mark.live
@pytest.mark.skipif(shutil.which("claude") is None, reason="claude CLI not installed")
def test_live_claude_cli() -> None:
    os.environ.setdefault("PLUGINSPECTOR_LIVE", "1")
    spec = load_providers()["claude-cli"]
    p = CliProvider(spec, LlmOptions(provider="claude-cli", model=""))
    c = p.complete_json(
        "Answer with JSON only.",
        'Return {"verdict": "confirmed"} and nothing else.',
        {"type": "object", "properties": {"verdict": {"type": "string"}}, "required": ["verdict"]},
        200,
    )
    assert c.data.get("verdict") == "confirmed"
