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
