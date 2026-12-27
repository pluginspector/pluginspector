"""The Anthropic provider, through the official SDK (extra: ``pluginspector[anthropic]``).

The SDK finds credentials itself: ``ANTHROPIC_API_KEY``, ``ANTHROPIC_AUTH_TOKEN`` or an
``ant auth login`` profile. Replies are constrained to the job's JSON schema with
``output_config.format``; on models that support it, a declined request is retried on a
fallback model server-side (``fallbacks: "default"``).
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from pluginspector.llm.config import LlmOptions
from pluginspector.llm.providers.base import Completion, ProviderError, digest, wire_schema

INSTALL_HINT = "the anthropic provider needs: pip install 'pluginspector[anthropic]'"
FALLBACK_BETA = "server-side-fallback-2026-07-01"
# Models the server-side refusal fallback is documented for.
FALLBACK_MODELS = frozenset(
    {
        "claude-opus-5-5",
        "claude-sonnet-5-5",
        "claude-fable-5-2",
        "claude-fable-5-1",
        "claude-opus-5",
    }
)
EFFORT = "medium"
TIMEOUT = 180.0


def _client() -> Any:
    try:
        import anthropic
    except ImportError:
        raise ProviderError("unavailable", INSTALL_HINT) from None
    return anthropic.Anthropic(timeout=TIMEOUT, max_retries=2)


def _map_error(exc: Exception) -> ProviderError | None:
    import anthropic

    if isinstance(exc, anthropic.APITimeoutError):
        return ProviderError("timeout", "Anthropic API did not answer in time")
    if isinstance(exc, anthropic.APIConnectionError):
        return ProviderError("unavailable", "cannot reach the Anthropic API")
    if isinstance(exc, anthropic.AuthenticationError | anthropic.PermissionDeniedError):
        return ProviderError("auth", "the Anthropic API refused the credentials")
    if isinstance(exc, anthropic.APIStatusError):
        return ProviderError("unavailable", f"Anthropic API answered HTTP {exc.status_code}")
    return None


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, options: LlmOptions, client: Any | None = None) -> None:
        self.options = options
        self.model = options.model
        self.client = client if client is not None else _client()
        base = str(getattr(self.client, "base_url", "") or "https://api.anthropic.com")
        self.endpoint = urlsplit(base).netloc or "api.anthropic.com"

    def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_output_tokens: int
    ) -> Completion:
        kwargs: dict[str, Any] = {
            "model": self.model,
            "max_tokens": max_output_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
            "output_config": {
                "effort": EFFORT,
                "format": {"type": "json_schema", "schema": wire_schema(schema)},
            },
        }
        fallback = self.model in FALLBACK_MODELS
        if fallback:
            kwargs["betas"] = [FALLBACK_BETA]
            kwargs["fallbacks"] = "default"
        raw = json.dumps(kwargs, sort_keys=True).encode()
        create = self.client.beta.messages.create if fallback else self.client.messages.create
        try:
            msg = create(**kwargs)
        except Exception as exc:
            mapped = _map_error(exc)
            if mapped is None:
                raise
            raise mapped from None
        if getattr(msg, "stop_reason", None) == "refusal":
            details = getattr(msg, "stop_details", None)
            category = getattr(details, "category", None) or "unspecified"
            raise ProviderError("refused", f"the model declined the request ({category})")
        text = next(
            (b.text for b in getattr(msg, "content", []) if getattr(b, "type", "") == "text"), None
        )
        try:
            data = json.loads(text) if isinstance(text, str) else None
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise ProviderError("invalid_reply", "the model did not reply with a JSON object")
        usage = getattr(msg, "usage", None)
        return Completion(
            data=data,
            input_tokens=int(getattr(usage, "input_tokens", 0) or 0),
            output_tokens=int(getattr(usage, "output_tokens", 0) or 0),
            bytes_sent=len(raw),
            sha256=digest(raw),
            endpoint=self.endpoint,
            raw_request=raw,
        )
