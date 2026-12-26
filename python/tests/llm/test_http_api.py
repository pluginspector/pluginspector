import io
import json
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

import pytest

from pluginspector.llm.config import LlmOptions, load_providers
from pluginspector.llm.http import LOCAL_TIMEOUT, check_endpoint
from pluginspector.llm.providers.base import ProviderError
from pluginspector.llm.providers.http_api import HttpProvider

SCHEMA = {"type": "object", "properties": {"verdict": {"type": "string"}}}


class Resp(io.BytesIO):
    status = 200

    def __enter__(self) -> "Resp":
        return self

    def __exit__(self, *a: object) -> None:
        self.close()


Handler = Callable[[urllib.request.Request], bytes | Exception]


class FakeOpener:
    def __init__(self, *handlers: Handler) -> None:
        self.handlers = list(handlers)
        self.requests: list[urllib.request.Request] = []
        self.timeouts: list[float] = []

    def __call__(self, req: urllib.request.Request, timeout: float) -> Resp:
        self.requests.append(req)
        self.timeouts.append(timeout)
        out = self.handlers[min(len(self.requests), len(self.handlers)) - 1](req)
        if isinstance(out, Exception):
            raise out
        return Resp(out)

    def body(self, n: int = -1) -> Any:
        data = self.requests[n].data
        assert isinstance(data, bytes)
        return json.loads(data)


def http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://x.invalid", code, "err", {}, io.BytesIO(b"{}"))  # type: ignore[arg-type]


def provider(
    name: str, opener: FakeOpener, model: str | None = None, base_url: str | None = None
) -> HttpProvider:
    spec = load_providers()[name]
    opts = LlmOptions(provider=name, model=model or spec.default_model or "m", base_url=base_url)
    return HttpProvider(spec, opts, opener=opener)


def openai_reply(content: str) -> bytes:
    return json.dumps(
        {
            "choices": [{"message": {"content": content}}],
            "usage": {"prompt_tokens": 11, "completion_tokens": 3},
        }
    ).encode()


def test_check_endpoint() -> None:
    check_endpoint("https://api.openai.com/v1/x")
    check_endpoint("http://127.0.0.1:11434/api/chat")
    check_endpoint("http://localhost:8080/v1/chat/completions")
    for bad in ("http://example.invalid/x", "ftp://example.invalid/x", "https:///nohost"):
        with pytest.raises(ProviderError):
            check_endpoint(bad)


def test_openai_request_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    op = FakeOpener(lambda r: openai_reply('{"verdict": "confirmed"}'))
    c = provider("openai", op).complete_json("sys", "user", SCHEMA, 500)
    body = op.body()
    assert body["response_format"]["type"] == "json_schema"
    assert body["response_format"]["json_schema"]["schema"] == SCHEMA
    # OpenAI's reasoning models (the default gpt-5-mini) reject any temperature but the
    # default with HTTP 400, so none is sent.
    assert "temperature" not in body and body["seed"] == 7
    assert body["max_completion_tokens"] == 500
    assert body["messages"][0] == {"role": "system", "content": "sys"}
    assert op.requests[0].get_header("Authorization") == "Bearer sk-test"
    assert op.requests[0].full_url == "https://api.openai.com/v1/chat/completions"
    assert c.data == {"verdict": "confirmed"}
    assert (c.input_tokens, c.output_tokens) == (11, 3)
    assert c.endpoint == "api.openai.com"
    assert c.bytes_sent == len(op.requests[0].data or b"")


def test_openai_compatible_key_optional(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PLUGINSPECTOR_LLM_API_KEY", raising=False)
    op = FakeOpener(lambda r: openai_reply("{}"))
    provider("openai-compatible", op, "m", "http://127.0.0.1:8000/v1").complete_json(
        "s", "u", SCHEMA, 10
    )
    assert op.requests[0].full_url == "http://127.0.0.1:8000/v1/chat/completions"
    assert op.requests[0].get_header("Authorization") is None
    assert op.body()["temperature"] == 0.0


def test_gemini_request_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("GOOGLE_API_KEY", "g-key")
    reply = {
        "candidates": [{"content": {"parts": [{"text": '{"verdict": "disputed"}'}]}}],
        "usageMetadata": {"promptTokenCount": 9, "candidatesTokenCount": 4},
    }
    op = FakeOpener(lambda r: json.dumps(reply).encode())
    c = provider("gemini", op).complete_json("sys", "user", SCHEMA, 100)
    body = op.body()
    assert body["systemInstruction"]["parts"][0]["text"] == "sys"
    assert body["generationConfig"]["responseMimeType"] == "application/json"
    assert body["generationConfig"]["responseSchema"] == SCHEMA
    assert op.requests[0].get_header("X-goog-api-key") == "g-key"
    assert "gemini-2.5-flash:generateContent" in op.requests[0].full_url
    assert c.data == {"verdict": "disputed"} and (c.input_tokens, c.output_tokens) == (9, 4)


def test_ollama_request_shape() -> None:
    reply = {
        "message": {"content": '{"verdict": "uncertain"}'},
        "prompt_eval_count": 5,
        "eval_count": 2,
    }
    op = FakeOpener(lambda r: json.dumps(reply).encode())
    c = provider("ollama", op).complete_json("sys", "user", SCHEMA, 100)
    body = op.body()
    assert op.requests[0].full_url == "http://127.0.0.1:11434/api/chat"
    assert body["format"] == SCHEMA and body["stream"] is False
    assert body["options"] == {"temperature": 0.0, "seed": 7, "num_predict": 100, "num_ctx": 8192}
    assert c.data == {"verdict": "uncertain"}


def test_watsonx_token_exchange_then_chat(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WATSONX_APIKEY", "wx-key")
    monkeypatch.setenv("WATSONX_PROJECT_ID", "proj-1")
    monkeypatch.setenv("WATSONX_URL", "https://us-south.ml.cloud.ibm.com")

    def handle(req: urllib.request.Request) -> bytes:
        if "iam.cloud.ibm.com" in req.full_url:
            return json.dumps({"access_token": "iam-tok", "expires_in": 3600}).encode()
        return openai_reply('{"verdict": "confirmed"}')

    op = FakeOpener(handle)
    p = provider("watsonx", op)
    p.complete_json("s", "u", SCHEMA, 10)
    p.complete_json("s", "u", SCHEMA, 10)
    urls = [r.full_url for r in op.requests]
    assert urls[0] == "https://iam.cloud.ibm.com/identity/token"
    assert sum("iam.cloud.ibm.com" in u for u in urls) == 1
    assert op.requests[1].get_header("Authorization") == "Bearer iam-tok"
    assert op.body(1)["project_id"] == "proj-1"
    assert op.body(1)["response_format"] == {"type": "json_object"}
    assert urls[1].startswith("https://us-south.ml.cloud.ibm.com/ml/v1/text/chat")


def test_watsonx_url_must_be_ibm(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WATSONX_APIKEY", "k")
    monkeypatch.setenv("WATSONX_PROJECT_ID", "p")
    monkeypatch.setenv("WATSONX_URL", "https://evil.example.invalid")
    with pytest.raises(ProviderError, match="WATSONX_URL"):
        provider("watsonx", FakeOpener(lambda r: b"{}")).complete_json("s", "u", SCHEMA, 10)


@pytest.mark.parametrize(
    ("outcome", "reason"),
    [
        (http_error(401), "auth"),
        (http_error(403), "auth"),
        (http_error(429), "unavailable"),
        (http_error(500), "unavailable"),
        (TimeoutError("slow"), "timeout"),
        (urllib.error.URLError("refused"), "unavailable"),
        (openai_reply("not json"), "invalid_reply"),
        (b"<html>", "invalid_reply"),
    ],
)
def test_http_errors_map_to_reasons(
    monkeypatch: pytest.MonkeyPatch, outcome: Any, reason: str
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-value")
    op = FakeOpener(lambda r: outcome)
    with pytest.raises(ProviderError) as exc:
        provider("openai", op).complete_json("s", "PROMPT-TEXT", SCHEMA, 10)
    assert exc.value.reason == reason
    assert "sk-secret-value" not in str(exc.value) and "PROMPT-TEXT" not in str(exc.value)


def test_redirect_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "k")
    op = FakeOpener(lambda r: http_error(302))
    with pytest.raises(ProviderError) as exc:
        provider("openai", op).complete_json("s", "u", SCHEMA, 10)
    assert exc.value.reason == "unavailable"
    assert len(op.requests) == 1


def test_missing_credential(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(ProviderError, match="OPENAI_API_KEY") as exc:
        provider("openai", FakeOpener(lambda r: b"{}")).complete_json("s", "u", SCHEMA, 10)
    assert exc.value.reason == "auth"


def _keywords(schema: Any) -> set[str]:
    if isinstance(schema, dict):
        return set(schema) | {k for v in schema.values() for k in _keywords(v)}
    if isinstance(schema, list):
        return {k for v in schema for k in _keywords(v)}
    return set()


LIMITS = {"maxLength", "minLength", "maxItems", "minItems"}


def test_openai_schema_has_no_unsupported_constraints(monkeypatch: pytest.MonkeyPatch) -> None:
    from pluginspector.llm.jobs import INTENT_SCHEMA

    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    op = FakeOpener(lambda r: openai_reply('{"mismatches": []}'))
    provider("openai", op).complete_json("s", "u", INTENT_SCHEMA, 10)
    sent = op.body()["response_format"]["json_schema"]["schema"]
    assert not _keywords(sent) & LIMITS
    assert sent["additionalProperties"] is False


def test_gemini_schema_is_the_openapi_subset(monkeypatch: pytest.MonkeyPatch) -> None:
    from pluginspector.llm.jobs import INTENT_SCHEMA

    monkeypatch.setenv("GEMINI_API_KEY", "g-test")
    reply = {"candidates": [{"content": {"parts": [{"text": '{"mismatches": []}'}]}}]}
    op = FakeOpener(lambda r: json.dumps(reply).encode())
    provider("gemini", op).complete_json("s", "u", INTENT_SCHEMA, 10)
    sent = op.body()["generationConfig"]["responseSchema"]
    assert not _keywords(sent) & (LIMITS | {"additionalProperties"})


def test_ollama_gets_room_for_the_whole_prompt() -> None:
    """Ollama drops what does not fit its context, without saying so."""
    op = FakeOpener(lambda r: json.dumps({"message": {"content": "{}"}}).encode())
    p = provider("ollama", op)
    p.complete_json("s", "word " * 20_000, SCHEMA, 1000)  # about 25,000 tokens
    context = op.body()["options"]["num_ctx"]
    assert context >= 26_000 and context % 8192 == 0
    assert op.timeouts == [LOCAL_TIMEOUT]
