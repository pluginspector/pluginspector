"""Substitute client variables and find which plugin files a command runs."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Literal

_VAR = re.compile(r"\$\{([^}]+)\}")


def resolve_vars(
    text: str,
    variables: Mapping[str, Literal["root", "data", "sep"]],
    root: str,
    data: str,
) -> tuple[str, list[str]]:
    missing: set[str] = set()
    values = {"root": root, "data": data, "sep": "/"}

    def sub(m: re.Match[str]) -> str:
        name = m.group(1)
        role = variables.get(name)
        if role is None:
            missing.add(name)
            return m.group(0)
        return values[role]

    return _VAR.sub(sub, text), sorted(missing)


def command_paths(argv: list[str], root: Path) -> list[str]:
    """Tokens of ``argv`` that name an existing file inside ``root``, as POSIX relative paths."""
    root_abs = root.resolve()
    # Tokens are compared with forward slashes, so the root must be too (Windows paths).
    prefix = root_abs.as_posix().rstrip("/") + "/"
    out: list[str] = []
    for token in argv:
        token = token.replace("\\", "/")
        if token.startswith(prefix):
            rel = token[len(prefix) :]
        elif token.startswith("./"):
            rel = token[2:]
        elif not token.startswith("/") and ("/" in token or "." in token):
            rel = token
        else:
            continue
        rel = os.path.normpath(rel).replace("\\", "/")
        if rel.startswith("../") or rel == ".." or os.path.isabs(rel):
            continue
        candidate = root_abs / rel
        if candidate.is_symlink() or not candidate.is_file():
            continue
        if root_abs not in candidate.resolve().parents:
            continue
        if rel not in out:
            out.append(rel)
    return out
