import builtins
import json
from types import SimpleNamespace
from typing import Any

import anthropic
import httpx2
import pytest

from pluginspector.llm.config import LlmOptions
from pluginspector.llm.providers.anthropic_sdk import AnthropicProvider
from pluginspector.llm.providers.base import ProviderError

SCHEMA = {"type": "object", "properties": {"verdict": {"type": "string"}}}
REQ = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")


def message(text: str, stop: str = "end_turn") -> Any:
    return SimpleNamespace(
        content=[
            SimpleNamespace(type="thinking", thinking=""),
            SimpleNamespace(type="text", text=text),
        ],
        stop_reason=stop,
        stop_details=SimpleNamespace(category="cyber", explanation="x")
        if stop == "refusal"
        else None,
        usage=SimpleNamespace(input_tokens=40, output_tokens=6),
    )


class FakeMessages:
    def __init__(self, reply: Any) -> None:
        self.reply = reply
        self.kwargs: dict[str, Any] | None = None

    def create(self, **kwargs: Any) -> Any:
        self.kwargs = kwargs
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


class FakeClient:
    def __init__(self, reply: Any) -> None:
        self.messages = FakeMessages(reply)
        self.beta = SimpleNamespace(messages=FakeMessages(reply))


def provider(client: FakeClient, model: str = "claude-opus-5-5") -> AnthropicProvider:
    return AnthropicProvider(LlmOptions(provider="anthropic", model=model), client=client)


def test_request_uses_structured_output_and_fallbacks() -> None:
    client = FakeClient(message('{"verdict": "confirmed"}'))
    c = provider(client).complete_json("sys", "user", SCHEMA, 800)
    kw = client.beta.messages.kwargs
    assert kw is not None and client.messages.kwargs is None
    assert kw["output_config"] == {
        "effort": "medium",
        "format": {"type": "json_schema", "schema": SCHEMA},
    }
    assert kw["fallbacks"] == "default"
    assert kw["betas"] == ["server-side-fallback-2026-07-01"]
    assert kw["system"] == "sys" and kw["max_tokens"] == 800
    assert kw["messages"] == [{"role": "user", "content": "user"}]
    for banned in ("temperature", "top_p", "top_k", "thinking"):
        assert banned not in kw
    assert c.data == {"verdict": "confirmed"}
    assert (c.input_tokens, c.output_tokens) == (40, 6)
    assert c.endpoint == "api.anthropic.com"
    assert json.loads(c.raw_request)["model"] == "claude-opus-5-5"


def test_older_model_has_no_fallbacks() -> None:
    client = FakeClient(message("{}"))
    provider(client, "claude-haiku-5-5").complete_json("s", "u", SCHEMA, 10)
    kw = client.messages.kwargs
    assert kw is not None and client.beta.messages.kwargs is None
    assert "fallbacks" not in kw and "betas" not in kw
    assert kw["output_config"]["format"]["type"] == "json_schema"


def test_refusal_is_an_error() -> None:
    with pytest.raises(ProviderError, match="cyber") as exc:
        provider(FakeClient(message("", "refusal"))).complete_json("s", "u", SCHEMA, 10)
    assert exc.value.reason == "refused"


def test_non_json_text_is_invalid_reply() -> None:
    with pytest.raises(ProviderError) as exc:
        provider(FakeClient(message("sure, here you go"))).complete_json("s", "u", SCHEMA, 10)
    assert exc.value.reason == "invalid_reply"


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (
            anthropic.AuthenticationError(
                "no", response=httpx2.Response(401, request=REQ), body=None
            ),
            "auth",
        ),
        (
            anthropic.RateLimitError(
                "slow down", response=httpx2.Response(429, request=REQ), body=None
            ),
            "unavailable",
        ),
        (
            anthropic.InternalServerError(
                "oops", response=httpx2.Response(500, request=REQ), body=None
            ),
            "unavailable",
        ),
        (anthropic.APITimeoutError(request=REQ), "timeout"),
        (anthropic.APIConnectionError(request=REQ), "unavailable"),
    ],
)
def test_sdk_errors_map(error: Exception, reason: str) -> None:
    with pytest.raises(ProviderError) as exc:
        provider(FakeClient(error)).complete_json("s", "PROMPT-TEXT", SCHEMA, 10)
    assert exc.value.reason == reason
    assert "PROMPT-TEXT" not in str(exc.value)


def test_missing_sdk_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def blocked(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "anthropic" or name.startswith("anthropic."):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", blocked)
    with pytest.raises(ProviderError, match=r"pluginspector\[anthropic\]") as exc:
        AnthropicProvider(LlmOptions(provider="anthropic", model="claude-opus-5-5"))
    assert exc.value.reason == "unavailable"


def _keywords(schema: Any) -> set[str]:
    if isinstance(schema, dict):
        return set(schema) | {k for v in schema.values() for k in _keywords(v)}
    if isinstance(schema, list):
        return {k for v in schema for k in _keywords(v)}
    return set()


def test_schema_sent_without_unsupported_constraints() -> None:
    # Structured outputs reject string-length and array-size limits; the reply is still
    # validated against the full schema locally.
    from pluginspector.llm.jobs import INTENT_SCHEMA

    client = FakeClient(message('{"mismatches": []}'))
    provider(client).complete_json("s", "u", INTENT_SCHEMA, 10)
    kw = client.beta.messages.kwargs
    assert kw is not None
    sent = kw["output_config"]["format"]["schema"]
    assert not _keywords(sent) & {"maxLength", "minLength", "maxItems", "minItems"}
    assert sent["additionalProperties"] is False
    assert "maxItems" in INTENT_SCHEMA["properties"]["mismatches"]  # caller's copy untouched
