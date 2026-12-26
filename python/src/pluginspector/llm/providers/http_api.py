"""Providers reached over plain HTTP: OpenAI, OpenAI-compatible, Gemini, watsonx and Ollama."""

from __future__ import annotations

import json
import os
import time
import urllib.parse
from typing import Any
from urllib.parse import urlsplit

from pluginspector.llm import http
from pluginspector.llm.config import LlmOptions, ProviderSpec
from pluginspector.llm.providers.base import (
    Completion,
    ProviderError,
    digest,
    estimate_tokens,
    wire_schema,
)

IAM_URL = "https://iam.cloud.ibm.com/identity/token"
OLLAMA_DEFAULT = "http://127.0.0.1:11434"
OLLAMA_CONTEXT = 8192


def _env(*names: str) -> str | None:
    for n in names:
        value = os.environ.get(n)
        if value:
            return value
    return None


def _need(*names: str) -> str:
    value = _env(*names)
    if value is None:
        raise ProviderError("auth", f"set {' or '.join(names)} to use this provider")
    return value


def _json_reply(text: Any, where: str) -> dict[str, Any]:
    if not isinstance(text, str):
        raise ProviderError("invalid_reply", f"{where} sent no text")
    try:
        data = json.loads(text)
    except ValueError:
        raise ProviderError("invalid_reply", f"{where} did not reply with a JSON object") from None
    if not isinstance(data, dict):
        raise ProviderError("invalid_reply", f"{where} did not reply with a JSON object")
    return data


def _dig(doc: Any, *path: str | int) -> Any:
    for key in path:
        try:
            doc = doc[key]
        except (KeyError, IndexError, TypeError):
            return None
    return doc


class HttpProvider:
    def __init__(
        self, spec: ProviderSpec, options: LlmOptions, opener: http.Opener | None = None
    ) -> None:
        self.spec = spec
        self.options = options
        self.name = spec.name
        self.model = options.model
        self.opener = opener
        self._iam: tuple[str, float] | None = None

    # -- per provider: (url, headers, body) and how to read the reply --------------------

    def _messages(self, system: str, user: str) -> list[dict[str, str]]:
        return [{"role": "system", "content": system}, {"role": "user", "content": user}]

    def _openai(
        self, system: str, user: str, schema: dict[str, Any], max_out: int
    ) -> tuple[str, dict[str, str], dict[str, Any]]:
        b = self.options.budget
        body = {
            "model": self.model,
            "messages": self._messages(system, user),
            "temperature": b.temperature,
            "seed": b.seed,
            "max_completion_tokens": max_out,
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "verdict", "schema": wire_schema(schema), "strict": True},
            },
        }
        if self.name == "openai":
            url = self.spec.endpoint or ""
            headers = {"Authorization": f"Bearer {_need('OPENAI_API_KEY')}"}
            # Reasoning models (gpt-5*, o*) accept only the default temperature.
            del body["temperature"]
        else:
            url = (self.options.base_url or "").rstrip("/") + "/chat/completions"
            key = _env("PLUGINSPECTOR_LLM_API_KEY")
            headers = {"Authorization": f"Bearer {key}"} if key else {}
        return url, headers, body

    def _gemini(
        self, system: str, user: str, schema: dict[str, Any], max_out: int
    ) -> tuple[str, dict[str, str], dict[str, Any]]:
        b = self.options.budget
        model = urllib.parse.quote(self.model, safe="")
        url = (self.spec.endpoint or "").replace("{model}", model)
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {
                "temperature": b.temperature,
                "seed": b.seed,
                "maxOutputTokens": max_out,
                "responseMimeType": "application/json",
                "responseSchema": wire_schema(schema, drop=frozenset({"additionalProperties"})),
            },
        }
        return url, {"x-goog-api-key": _need("GEMINI_API_KEY", "GOOGLE_API_KEY")}, body

    def _watsonx(
        self, system: str, user: str, schema: dict[str, Any], max_out: int
    ) -> tuple[str, dict[str, str], dict[str, Any]]:
        api_key = _need("WATSONX_APIKEY")
        project = _need("WATSONX_PROJECT_ID")
        base = _need("WATSONX_URL").rstrip("/")
        host = urlsplit(base).hostname or ""
        if urlsplit(base).scheme != "https" or not host.endswith(".ml.cloud.ibm.com"):
            raise ProviderError(
                "unavailable", "WATSONX_URL must be https://<region>.ml.cloud.ibm.com"
            )
        url = (self.spec.endpoint or "").replace("{WATSONX_URL}", base)
        body = {
            "model_id": self.model,
            "project_id": project,
            "messages": self._messages(system, user),
            "temperature": self.options.budget.temperature,
            "max_tokens": max_out,
            "response_format": {"type": "json_object"},
        }
        return url, {"Authorization": f"Bearer {self._iam_token(api_key)}"}, body

    def _iam_token(self, api_key: str) -> str:
        if self._iam is not None and self._iam[1] > time.monotonic():
            return self._iam[0]
        form = urllib.parse.urlencode(
            {"grant_type": "urn:ibm:params:oauth:grant-type:apikey", "apikey": api_key}
        ).encode()
        doc = http.post(
            IAM_URL,
            form,
            {},
            content_type="application/x-www-form-urlencoded",
            opener=self.opener,
        )
        token = _dig(doc, "access_token")
        if not isinstance(token, str):
            raise ProviderError("auth", "IBM Cloud IAM did not return a token")
        expires = _dig(doc, "expires_in")
        ttl = float(expires) - 60 if isinstance(expires, int | float) else 0.0
        self._iam = (token, time.monotonic() + max(ttl, 0.0))
        return token

    def _ollama(
        self, system: str, user: str, schema: dict[str, Any], max_out: int
    ) -> tuple[str, dict[str, str], dict[str, Any]]:
        b = self.options.budget
        url = (self.options.base_url or OLLAMA_DEFAULT).rstrip("/") + "/api/chat"
        # Ollama cuts a prompt that is longer than its context, without a word. Room for all of
        # it, in steps, so that the model is not loaded again for every request.
        need = estimate_tokens(system) + estimate_tokens(user) + max_out
        context = max(OLLAMA_CONTEXT, -(-need * 5 // 4 // OLLAMA_CONTEXT) * OLLAMA_CONTEXT)
        body = {
            "model": self.model,
            "messages": self._messages(system, user),
            "stream": False,
            "format": wire_schema(schema),
            "options": {
                "temperature": b.temperature,
                "seed": b.seed,
                "num_predict": max_out,
                "num_ctx": context,
            },
        }
        return url, {}, body

    def _read(self, doc: Any, where: str) -> tuple[dict[str, Any], int | None, int | None]:
        if self.name == "gemini":
            text = _dig(doc, "candidates", 0, "content", "parts", 0, "text")
            usage = (
                _dig(doc, "usageMetadata", "promptTokenCount"),
                _dig(doc, "usageMetadata", "candidatesTokenCount"),
            )
        elif self.name == "ollama":
            text = _dig(doc, "message", "content")
            usage = (_dig(doc, "prompt_eval_count"), _dig(doc, "eval_count"))
        else:
            text = _dig(doc, "choices", 0, "message", "content")
            usage = (_dig(doc, "usage", "prompt_tokens"), _dig(doc, "usage", "completion_tokens"))
        ints = tuple(u if isinstance(u, int) else None for u in usage)
        return _json_reply(text, where), ints[0], ints[1]

    def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_output_tokens: int
    ) -> Completion:
        build = {
            "openai": self._openai,
            "openai-compatible": self._openai,
            "gemini": self._gemini,
            "watsonx": self._watsonx,
            "ollama": self._ollama,
        }[self.name]
        url, headers, body = build(system, user, schema, max_output_tokens)
        raw = json.dumps(body).encode()
        where = http.host_of(url)
        limit = http.LOCAL_TIMEOUT if self.name == "ollama" else http.TIMEOUT
        doc = http.post(url, raw, headers, timeout=limit, opener=self.opener)
        data, tokens_in, tokens_out = self._read(doc, where)
        return Completion(
            data=data,
            input_tokens=tokens_in if tokens_in is not None else estimate_tokens(system + user),
            output_tokens=tokens_out
            if tokens_out is not None
            else estimate_tokens(json.dumps(data)),
            bytes_sent=len(raw),
            sha256=digest(raw),
            endpoint=where,
            raw_request=raw,
        )
