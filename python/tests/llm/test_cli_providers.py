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
    r = FakeRunner(done('{"verdict": "confirmed"}'))
    c = provider("bob-cli", r, "anything").complete_json("SYS", "USER-TEXT", SCHEMA, 10)
    assert r.files == ["prompt.md"]
    assert "USER-TEXT" in r.prompt_file["prompt.md"]
    assert r.kwargs["input"] is None
    assert r.argv[:2] == ["bob", "run"] and "--disable-mcp" in r.argv
    assert not any("USER-TEXT" in a for a in r.argv)
    assert "anything" not in r.argv  # bob has no model flag
    assert c.data == {"verdict": "confirmed"}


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
