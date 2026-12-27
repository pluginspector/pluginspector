import click
import pytest

from pluginspector.llm.config import Budget, load_providers, options_from_cli

NAMES = {
    "anthropic",
    "openai",
    "gemini",
    "watsonx",
    "openai-compatible",
    "ollama",
    "claude-cli",
    "codex-cli",
    "gemini-cli",
    "copilot-cli",
    "bob-cli",
}


def test_providers_yaml_lists_every_provider() -> None:
    specs = load_providers()
    assert set(specs) == NAMES
    for name, spec in specs.items():
        if spec.kind in ("http", "sdk") and name not in ("openai-compatible", "ollama"):
            assert spec.endpoint is not None
            assert spec.endpoint.startswith("https://") or spec.endpoint.startswith("{WATSONX_URL}")
        if spec.kind == "cli":
            assert spec.argv and spec.argv[0] == name.removesuffix("-cli")
    assert specs["anthropic"].default_model == "claude-opus-5-5"


def test_budget_reads_workflow_seconds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PLUGINSPECTOR_MAX_WORKFLOW_SECONDS", "30")
    assert Budget().max_seconds == 30.0
    monkeypatch.setenv("PLUGINSPECTOR_MAX_WORKFLOW_SECONDS", "abc")
    assert Budget().max_seconds == 1080.0
    monkeypatch.delenv("PLUGINSPECTOR_MAX_WORKFLOW_SECONDS")
    assert Budget().max_seconds == 1080.0


def test_a_local_model_gets_more_time(monkeypatch: pytest.MonkeyPatch) -> None:
    def seconds(provider: str) -> float:
        return options_from_cli(provider, "m", None, "en", None, None).budget.max_seconds

    monkeypatch.delenv("PLUGINSPECTOR_MAX_WORKFLOW_SECONDS", raising=False)
    assert (seconds("ollama"), seconds("openai")) == (7200.0, 1080.0)
    monkeypatch.setenv("PLUGINSPECTOR_MAX_WORKFLOW_SECONDS", "30")
    assert seconds("ollama") == 30.0


def test_options_from_cli_errors() -> None:
    with pytest.raises(click.UsageError, match="anthropic"):
        options_from_cli("nope", None, None, "en", None, None)
    with pytest.raises(click.UsageError, match="--llm-base-url"):
        options_from_cli("openai-compatible", "m", None, "en", None, None)
    with pytest.raises(click.UsageError, match="--llm-model"):
        options_from_cli(
            "openai-compatible", None, "https://llm.example.invalid/v1", "en", None, None
        )


def test_options_from_cli_defaults() -> None:
    o = options_from_cli("anthropic", None, None, "en", 5000, None)
    assert o.provider == "anthropic"
    assert o.model == "claude-opus-5-5"
    assert o.budget.max_input_tokens == 5000
    assert o.budget.language == "en"
