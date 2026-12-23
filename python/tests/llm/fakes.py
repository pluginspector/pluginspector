"""Providers for tests: scripted replies, or replies recorded in a JSON file."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pluginspector.llm.providers.base import Completion, digest, estimate_tokens

Reply = dict[str, Any] | Exception
_NONCE = re.compile(r"(<<<(?:DATA|END) )[0-9a-f]+")


def _completion(system: str, user: str, schema: dict[str, Any], data: dict[str, Any]) -> Completion:
    body = json.dumps({"system": system, "user": user, "schema": schema}, sort_keys=True).encode()
    return Completion(
        data=data,
        input_tokens=estimate_tokens(system) + estimate_tokens(user),
        output_tokens=estimate_tokens(json.dumps(data)),
        bytes_sent=len(body),
        sha256=digest(body),
        endpoint="test",
        raw_request=body,
    )


class ScriptedProvider:
    name = "scripted"
    model = "test-model"

    def __init__(self, replies: Callable[[str, str, dict[str, Any]], Reply]) -> None:
        self.replies = replies
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_output_tokens: int
    ) -> Completion:
        self.calls.append((system, user, schema))
        reply = self.replies(system, user, schema)
        if isinstance(reply, Exception):
            raise reply
        return _completion(system, user, schema, reply)


def recording_key(user: str) -> str:
    """The prompt with its random nonce taken out, hashed."""
    return hashlib.sha256(_NONCE.sub(r"\1N", user).encode()).hexdigest()[:16]


class RecordedProvider:
    name = "recorded"
    model = "test-model"

    def __init__(self, path: Path) -> None:
        self.path = path
        self.recordings: dict[str, dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))

    def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_output_tokens: int
    ) -> Completion:
        key = recording_key(user)
        if key not in self.recordings:
            raise AssertionError(
                f"no recording for key {key} in {self.path.name}; prompt starts: {user[:200]!r}"
            )
        return _completion(system, user, schema, self.recordings[key])
