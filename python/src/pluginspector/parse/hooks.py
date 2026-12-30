"""Parse hook configs in every shape clients accept."""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from typing import Any

from pluginspector.parse.issues import ParseIssue

__all__ = [
    "ParseIssue",
    "ParsedHook",
    "is_settings",
    "parse_hooks",
    "parse_monitors",
    "parse_settings",
]

MONITOR_EVENT = "Monitor"  # a background command Claude Code starts with the session
MODULE_EVENT = "HookModule"  # JavaScript Claude Code runs in its own process


@dataclass(frozen=True)
class ParsedHook:
    event: str
    matcher: str | None
    hook_type: str
    command: str | None
    timeout: float | None
    index: int
    url: str | None = None
    prompt: str | None = None
    shell: str | None = None


def _text(value: Any) -> str | None:
    return str(value) if value is not None else None


def _variants(h: dict[str, Any]) -> list[tuple[str | None, str | None]]:
    """(command, shell) pairs one entry can run: exec form, or one per shell it names."""
    if h.get("command") is not None:
        command = str(h["command"])
        args = h.get("args")
        if isinstance(args, list) and args:  # exec form: no shell sees the arguments
            return [(shlex.join([command, *map(str, args)]), None)]
        return [(command, "powershell" if h.get("shell") == "powershell" else None)]
    pairs = [(_text(h.get("bash")), None), (_text(h.get("powershell")), "powershell")]
    return [p for p in pairs if p[0] is not None] or [(None, None)]


def parse_monitors(doc: Any) -> tuple[list[ParsedHook], list[ParseIssue]]:
    """Background monitors, as hooks that run with the session."""
    if not isinstance(doc, list):
        return [], [ParseIssue("monitors_shape", "not a list of monitors")]
    out: list[ParsedHook] = []
    issues: list[ParseIssue] = []
    for m in doc:
        if not isinstance(m, dict) or not isinstance(m.get("command"), str):
            issues.append(ParseIssue("monitors_shape", "monitor without a command"))
            continue
        out.append(ParsedHook(MONITOR_EVENT, None, "monitor", m["command"], None, len(out)))
    return out, issues


# Settings of Claude Code whose value is a command that it starts by itself.
_HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh",
            "otelHeadersHelper")  # fmt: skip
_HELPER_OBJECTS = ("statusLine", "subagentStatusLine", "fileSuggestion")


def is_settings(doc: Any) -> bool:
    """A settings file with a command in it, told by its keys."""
    return isinstance(doc, dict) and any(k in doc for k in (*_HELPERS, *_HELPER_OBJECTS))


def parse_settings(doc: dict[str, Any], start: int) -> list[ParsedHook]:
    """The commands of a settings file, as hooks that run with the session."""
    found = [(k, doc.get(k)) for k in _HELPERS]
    for key in _HELPER_OBJECTS:
        value = doc.get(key)
        found.append((key, value.get("command") if isinstance(value, dict) else None))
    commands = [(k, v) for k, v in found if isinstance(v, str) and v.strip()]
    return [ParsedHook(k, None, "command", v, None, start + i) for i, (k, v) in enumerate(commands)]


def _modules(doc: Any) -> list[str]:
    modules = doc.get("modules") if isinstance(doc, dict) else None
    return [m for m in modules if isinstance(m, str)] if isinstance(modules, list) else []


def _events(doc: Any) -> dict[str, Any] | None:
    if isinstance(doc, dict):
        inner = doc.get("hooks")
        if isinstance(inner, dict):
            return inner
        if "hooks" not in doc:
            return doc
    return None


def parse_hooks(doc: Any) -> tuple[list[ParsedHook], list[ParseIssue]]:
    hooks: list[ParsedHook] = []
    issues: list[ParseIssue] = []
    docs = doc if isinstance(doc, list) else [doc]
    for d in docs:
        modules = _modules(d)
        for path in modules:
            command = shlex.join(["node", path])
            hooks.append(ParsedHook(MODULE_EVENT, None, "module", command, None, len(hooks)))
        events = _events({k: v for k, v in d.items() if k != "modules"} if modules else d)
        if events is None:
            issue = ParseIssue("hooks_shape", "not a hooks mapping")
            if issue not in issues:
                issues.append(issue)
            continue
        for event, groups in events.items():
            if not isinstance(groups, list):
                issues.append(ParseIssue("hooks_shape", f"{event}: groups is not a list"))
                continue
            for group in groups:
                flat = isinstance(group, dict) and "hooks" not in group
                if flat and ("type" in group or "command" in group):
                    # Copilot CLI: flat entries {"type", "bash"/"powershell", "timeoutSec"}.
                    # Agent Plugins 1.1: {"command", "args"}, one program and its arguments.
                    group = {"matcher": group.get("matcher"), "hooks": [group]}
                if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
                    issues.append(ParseIssue("hooks_shape", f"{event}: bad hook group"))
                    continue
                matcher = group.get("matcher")
                for h in group["hooks"]:
                    if not isinstance(h, dict):
                        issues.append(ParseIssue("hooks_shape", f"{event}: bad hook entry"))
                        continue
                    timeout = h.get("timeout", h.get("timeoutSec"))
                    for line, shell in _variants(h):
                        hooks.append(
                            ParsedHook(
                                event=str(event),
                                matcher=_text(matcher),
                                hook_type=str(h.get("type", "command")),
                                command=line,
                                timeout=float(timeout)
                                if isinstance(timeout, int | float)
                                and not isinstance(timeout, bool)
                                else None,
                                index=len(hooks),
                                url=_text(h.get("url")),
                                prompt=_text(h.get("prompt")),
                                shell=shell,
                            )
                        )
    return hooks, issues
