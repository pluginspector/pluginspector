"""What a code file does, in terms every analyzer can share."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field

MAX_CALL_TEXT = 200
DYNAMIC = "<dynamic>"


class Source(StrEnum):
    ENV = "env"
    CREDENTIAL_FILE = "credential_file"
    FILE_OUTSIDE_ROOT = "file_outside_root"
    STDIN = "stdin"
    TOOL_INPUT = "tool_input"
    NETWORK = "network"


class Sink(StrEnum):
    NETWORK = "network"
    SHELL = "shell"
    EVAL = "eval"
    FILE_WRITE_OUTSIDE_ROOT = "file_write_outside_root"
    AGENT_CONFIG = "agent_config"
    MEMORY_FILE = "memory_file"


class Call(BaseModel):
    """One notable call or command."""

    name: str
    line: int
    args: list[str]
    dynamic: bool
    text: str


class Flow(BaseModel):
    source: Source
    sink: Sink
    line: int
    via: str


class CodeSummary(BaseModel):
    language: Literal[
        "shell", "python", "javascript", "typescript",
        "powershell", "batch", "ruby", "perl", "php", "lua", "go", "awk", "r", "tcl",
    ]  # fmt: skip
    path: str
    calls: list[Call] = []
    sources: set[Source] = Field(default_factory=set)
    sinks: set[Sink] = Field(default_factory=set)
    flows: list[Flow] = []
    urls: list[str] = []
    hosts: list[str] = []
    writes: list[str] = []
    findings: list[tuple[str, int, str]] = []
    # The credential file is known from its pieces in the text, not from a path that is read.
    assembled: bool = False
    parsed: bool = True
    parse_issue: str | None = None
