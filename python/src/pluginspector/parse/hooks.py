"""Parse hook configs in every shape clients accept."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pluginspector.parse.issues import ParseIssue

__all__ = ["ParseIssue", "ParsedHook", "parse_hooks"]


@dataclass(frozen=True)
class ParsedHook:
    event: str
    matcher: str | None
    hook_type: str
    command: str | None
    timeout: float | None
    index: int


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
        events = _events(d)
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
                if isinstance(group, dict) and "hooks" not in group and "type" in group:
                    # Copilot CLI: flat entries {"type", "bash"/"powershell", "timeoutSec"}.
                    group = {"matcher": group.get("matcher"), "hooks": [group]}
                if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
                    issues.append(ParseIssue("hooks_shape", f"{event}: bad hook group"))
                    continue
                matcher = group.get("matcher")
                for h in group["hooks"]:
                    if not isinstance(h, dict):
                        issues.append(ParseIssue("hooks_shape", f"{event}: bad hook entry"))
                        continue
                    cmd = h.get("command", h.get("bash", h.get("powershell")))
                    timeout = h.get("timeout", h.get("timeoutSec"))
                    hooks.append(
                        ParsedHook(
                            event=str(event),
                            matcher=str(matcher) if matcher is not None else None,
                            hook_type=str(h.get("type", "command")),
                            command=str(cmd) if cmd is not None else None,
                            timeout=float(timeout)
                            if isinstance(timeout, int | float) and not isinstance(timeout, bool)
                            else None,
                            index=len(hooks),
                        )
                    )
    return hooks, issues
