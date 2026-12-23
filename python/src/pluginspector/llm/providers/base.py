"""What every LLM provider offers the stage: one JSON-schema completion at a time."""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, Protocol

if TYPE_CHECKING:
    from pluginspector.llm.config import LlmOptions

Reason = Literal["unavailable", "refused", "invalid_reply", "timeout", "auth"]


class ProviderError(Exception):
    """A provider could not answer. The message never carries the prompt or a credential."""

    def __init__(self, reason: Reason, message: str = "") -> None:
        super().__init__(message or reason)
        self.reason: Reason = reason


@dataclass(frozen=True)
class Completion:
    data: dict[str, Any]
    input_tokens: int
    output_tokens: int
    bytes_sent: int
    sha256: str
    endpoint: str
    raw_request: bytes  # for --llm-log only; never put in a report


class Provider(Protocol):
    name: str
    model: str

    def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_output_tokens: int
    ) -> Completion: ...


# Limits that providers' structured-output modes reject (Anthropic, OpenAI strict) or do not
# know; replies are still validated against the full schema after they arrive.
_LIMITS = frozenset({"maxLength", "minLength", "maxItems", "minItems"})


def wire_schema(schema: Any, *, drop: frozenset[str] = frozenset()) -> Any:
    """A copy of ``schema`` for a provider: without size limits and the ``drop`` keywords."""
    if isinstance(schema, dict):
        skip = _LIMITS | drop
        return {k: wire_schema(v, drop=drop) for k, v in schema.items() if k not in skip}
    if isinstance(schema, list):
        return [wire_schema(v, drop=drop) for v in schema]
    return schema


def estimate_tokens(text: str) -> int:
    return math.ceil(len(text.encode("utf-8")) / 4)


def digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def make_provider(options: LlmOptions) -> Provider:
    from pluginspector.llm.config import load_providers

    spec = load_providers()[options.provider]
    if spec.kind == "http":
        from pluginspector.llm.providers.http_api import HttpProvider

        return HttpProvider(spec, options)
    if spec.kind == "sdk":
        from pluginspector.llm.providers.anthropic_sdk import AnthropicProvider

        return AnthropicProvider(options)
    from pluginspector.llm.providers.cli import CliProvider

    return CliProvider(spec, options)
