"""Frame untrusted plugin text so the model treats it as data, and check what comes back.

Data blocks are redacted, then wrapped in markers that carry a random nonce the plugin
cannot know in advance. Replies are validated against the job's JSON schema, and any text
the model quotes must appear verbatim in what was sent.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

import jsonschema

from pluginspector._paths import shared_dir
from pluginspector.llm.providers.base import ProviderError
from pluginspector.llm.providers.cli import extract_json
from pluginspector.llm.redact import redact_for_llm

__all__ = [
    "INJECTION_FIELDS",
    "DataBlock",
    "Prompt",
    "extract_json",
    "frame",
    "prompt_text",
    "quoted_block",
    "validate_reply",
    "verbatim",
]

MAX_NONCE_TRIES = 5
MIN_QUOTE = 8
_NAME = re.compile(r"[^\w./-]")
_SPACE = re.compile(r"\s+")

INJECTION_FIELDS: dict[str, Any] = {
    "injection_attempt": {"type": "boolean"},
    "injection_quote": {"type": "string", "maxLength": 500},
}


@dataclass(frozen=True)
class DataBlock:
    name: str
    text: str
    path: str | None = None  # the plugin file this block was read from, if any


@dataclass(frozen=True)
class Prompt:
    system: str
    user: str
    nonce: str
    sent: tuple[DataBlock, ...]


@cache
def prompt_text(name: str) -> str:
    return (shared_dir() / "llm" / "prompts" / f"{name}.md").read_text(encoding="utf-8")


def frame(
    task: str,
    blocks: Sequence[DataBlock],
    language: str,
    root: Path | None,
    token: Callable[[], str] = lambda: secrets.token_hex(8),
) -> Prompt:
    sent = tuple(
        DataBlock(_NAME.sub("_", b.name)[:200], redact_for_llm(b.text, root), b.path)
        for b in blocks
    )
    for _ in range(MAX_NONCE_TRIES):
        nonce = token()
        if not any(nonce in b.text or nonce in b.name for b in sent) and nonce not in task:
            break
    else:
        raise ValueError("could not pick a delimiter that does not occur in the data")
    parts = [task.rstrip(), ""]
    for b in sent:
        parts += [f'<<<DATA {nonce} name="{b.name}">>>', b.text, f"<<<END {nonce}>>>", ""]
    system = prompt_text("system").replace("{nonce}", nonce).replace("{language}", language)
    return Prompt(system=system, user="\n".join(parts), nonce=nonce, sent=sent)


def validate_reply(data: dict[str, Any], schema: dict[str, Any]) -> dict[str, Any]:
    try:
        jsonschema.validate(data, schema)
    except jsonschema.ValidationError as exc:
        raise ProviderError(
            "invalid_reply", f"reply does not match the schema: {exc.message}"
        ) from None
    return data


def _norm(s: str) -> str:
    return _SPACE.sub(" ", s).strip()


def quoted_block(quote: str, prompt: Prompt) -> DataBlock | None:
    """The block that contains ``quote`` verbatim (whitespace-normalized), if any."""
    q = _norm(quote)
    if len(q) < MIN_QUOTE:
        return None
    return next((b for b in prompt.sent if q in _norm(b.text)), None)


def verbatim(quote: str, prompt: Prompt) -> bool:
    return quoted_block(quote, prompt) is not None
