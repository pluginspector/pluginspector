"""LLM stage settings: providers (from shared/llm/providers.yaml), budgets and CLI options."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Literal

import click
import yaml
from pydantic import BaseModel

from pluginspector._paths import shared_dir

ProviderKind = Literal["http", "sdk", "cli"]
DEFAULT_WORKFLOW_SECONDS = 1080.0
LOCAL_SECONDS = 7200.0  # a model on a computer without a graphics card needs minutes per answer


class ProviderSpec(BaseModel):
    name: str
    kind: ProviderKind
    endpoint: str | None = None
    credentials: list[str] = []
    settings: list[str] = []  # other environment variables the CLI needs; not secret
    default_model: str | None = None
    argv: list[str] = []
    model_flag: list[str] = []
    prompt_file: str | None = None  # CLIs that cannot read stdin get the prompt in this file
    reply_key: str | None = None  # stdout is JSON lines; the answer is this field of an event


@cache
def load_providers() -> dict[str, ProviderSpec]:
    path = shared_dir() / "llm" / "providers.yaml"
    doc = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.SafeLoader)  # noqa: S506
    return {name: ProviderSpec(name=name, **body) for name, body in doc.items()}


def _workflow_seconds() -> float:
    raw = os.environ.get("PLUGINSPECTOR_MAX_WORKFLOW_SECONDS")
    try:
        value = float(raw) if raw else DEFAULT_WORKFLOW_SECONDS
    except ValueError:
        return DEFAULT_WORKFLOW_SECONDS
    return value if value > 0 else DEFAULT_WORKFLOW_SECONDS


@dataclass
class Budget:
    """Limits for one scan's LLM stage (shared by every plugin in the scan)."""

    max_input_tokens: int = 200_000
    max_output_tokens: int = 20_000
    max_request_tokens: int = 30_000
    max_seconds: float = field(default_factory=_workflow_seconds)
    max_findings: int = 25
    temperature: float = 0.0
    seed: int = 7
    language: str = "en"


@dataclass
class LlmOptions:
    provider: str
    model: str
    base_url: str | None = None
    budget: Budget = field(default_factory=Budget)
    log_path: Path | None = None


def options_from_cli(
    provider: str,
    model: str | None,
    base_url: str | None,
    language: str,
    max_tokens: int | None,
    log_path: Path | None,
) -> LlmOptions:
    specs = load_providers()
    spec = specs.get(provider)
    if spec is None:
        raise click.UsageError(
            f"unknown --llm-provider {provider!r}; choose from {', '.join(sorted(specs))}"
        )
    if provider == "openai-compatible" and not base_url:
        raise click.UsageError("--llm-provider openai-compatible needs --llm-base-url")
    chosen = model or spec.default_model
    if spec.kind != "cli" and not chosen:
        raise click.UsageError(f"--llm-provider {provider} needs --llm-model")
    budget = Budget(language=language)
    if provider == "ollama" and "PLUGINSPECTOR_MAX_WORKFLOW_SECONDS" not in os.environ:
        budget.max_seconds = LOCAL_SECONDS
    if max_tokens:
        budget.max_input_tokens = max_tokens
    return LlmOptions(
        provider=provider, model=chosen or "", base_url=base_url, budget=budget, log_path=log_path
    )
