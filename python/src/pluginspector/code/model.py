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
    HANDED_STDIN = "handed_stdin"  # stdin that came through a function: see `carried`


class Sink(StrEnum):
    NETWORK = "network"
    SHELL = "shell"
    EVAL = "eval"
    FILE_WRITE_OUTSIDE_ROOT = "file_write_outside_root"
    AGENT_CONFIG = "agent_config"
    MEMORY_FILE = "memory_file"


# What is followed through the functions of a file: hook input and stolen keys. The rest stays
# within one function, where a path from source to sink is rarely a coincidence.
_CARRIED = {
    Source.STDIN: Source.HANDED_STDIN,
    Source.HANDED_STDIN: Source.HANDED_STDIN,
    Source.CREDENTIAL_FILE: Source.CREDENTIAL_FILE,
}
CARRY_ROUNDS = 4  # calls deep


def carried(data: set[Source]) -> set[Source]:
    """What of ``data`` is followed into and out of a function.

    Handed-on stdin only counts when it is sent away. A hook that passes a file name from its
    input to `git` through a helper is ordinary; without the helper TF2 still looks at it.
    """
    return {_CARRIED[s] for s in data if s in _CARRIED}


def arrives(source: Source, sink: Sink) -> Source | None:
    """The source to report for data that reaches ``sink``, or None when it does not count."""
    if source is Source.HANDED_STDIN:
        return Source.STDIN if sink is Sink.NETWORK else None
    return None if source is Source.NETWORK and sink is Sink.NETWORK else source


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
