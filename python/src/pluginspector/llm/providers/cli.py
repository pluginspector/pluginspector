"""Providers that reuse a local agent CLI and the user's own login (claude, codex, gemini, ...).

The prompt goes on stdin, never in argv. The CLI runs in a fresh empty directory, so it
cannot load the scanned plugin's own instructions, hooks or MCP servers, with a short
allow-list of environment variables plus the provider's credential variables.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pluginspector.llm.config import LlmOptions, ProviderSpec
from pluginspector.llm.providers.base import Completion, ProviderError, digest, estimate_tokens
from pluginspector.report.sanitize import clean

TIMEOUT = 180.0
ALLOWED_ENV = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "SYSTEMROOT",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
    }
)
Runner = Callable[..., subprocess.CompletedProcess[str]]


def extract_json(text: str) -> dict[str, Any] | None:
    """The first JSON object in ``text`` (agent CLIs may wrap it in prose or a code fence)."""
    decoder = json.JSONDecoder()
    start = text.find("{")
    while start != -1:
        try:
            value, _ = decoder.raw_decode(text, start)
        except ValueError:
            start = text.find("{", start + 1)
            continue
        if isinstance(value, dict):
            return value
        start = text.find("{", start + 1)
    return None


def last_reply(stdout: str, key: str) -> str:
    """The last text under ``key`` in JSON-lines output, or "" when no event has one."""
    reply = ""
    for line in stdout.splitlines():
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(event, dict) and isinstance(event.get(key), str):
            reply = event[key]
    return reply


class CliProvider:
    def __init__(
        self, spec: ProviderSpec, options: LlmOptions, runner: Runner = subprocess.run
    ) -> None:
        self.spec = spec
        self.options = options
        self.name = spec.name
        self.model = options.model or "default"
        self.runner = runner

    def _argv(self) -> list[str]:
        argv = list(self.spec.argv)
        if self.options.model and self.spec.model_flag:
            argv += [a.replace("{model}", self.options.model) for a in self.spec.model_flag]
        return argv

    def _env(self) -> dict[str, str]:
        keep = ALLOWED_ENV | set(self.spec.credentials) | set(self.spec.settings)
        return {k: v for k, v in os.environ.items() if k in keep}

    def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_output_tokens: int
    ) -> Completion:
        prompt = (
            f"{system}\n\n{user}\n\nReply with one JSON object that matches this schema:\n"
            f"{json.dumps(schema)}\n"
        )
        argv = self._argv()
        exe = argv[0]
        with tempfile.TemporaryDirectory(prefix="pluginspector-llm-") as empty:
            stdin = prompt
            if self.spec.prompt_file:
                (Path(empty) / self.spec.prompt_file).write_text(prompt, encoding="utf-8")
                stdin = ""  # not None: an inherited stdin that stays open can block the CLI
            try:
                done = self.runner(
                    argv,
                    input=stdin,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    cwd=empty,
                    env=self._env(),
                    timeout=TIMEOUT,
                    check=False,
                )
            except FileNotFoundError:
                raise ProviderError(
                    "unavailable", f"install {exe} or choose another --llm-provider"
                ) from None
            except subprocess.TimeoutExpired:
                raise ProviderError(
                    "timeout", f"{exe} did not answer within {TIMEOUT:.0f} s"
                ) from None
        if done.returncode != 0:
            first = clean((done.stderr or "").strip().splitlines()[0] if done.stderr else "")[:200]
            raise ProviderError(
                "unavailable",
                f"{exe} exited with {done.returncode}" + (f": {first}" if first else ""),
            )
        reply = done.stdout or ""
        if self.spec.reply_key:
            reply = last_reply(reply, self.spec.reply_key)
        data = extract_json(reply)
        if data is None:
            raise ProviderError("invalid_reply", f"{exe} did not reply with a JSON object")
        raw = prompt.encode("utf-8")
        return Completion(
            data=data,
            input_tokens=estimate_tokens(prompt),
            output_tokens=estimate_tokens(reply),
            bytes_sent=len(raw),
            sha256=digest(raw),
            endpoint=f"cli:{self.name}",
            raw_request=raw,
        )
