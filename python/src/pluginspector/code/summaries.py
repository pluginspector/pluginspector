"""Every code file and hook command of a plugin, summarized once per scan."""

from __future__ import annotations

from typing import Literal

from pluginspector.analyzers.context import AnalysisContext
from pluginspector.code import js, python, shell
from pluginspector.code.js import summarize_js
from pluginspector.code.model import Call, CodeSummary
from pluginspector.code.python import summarize_python
from pluginspector.code.shell import summarize_shell
from pluginspector.models import CompletenessIssue, Component, ComponentKind, Plugin, Reach

COMMAND_SUFFIX = "#command"
_CACHE_KEY = "code.summaries"
_SHELL_SUFFIXES = (".sh", ".bash", ".zsh", ".ksh")
_JS_SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")
_TOO_LARGE = ("file_too_large", "total_size_limit")

Lang = Literal["shell", "python", "js"]


def language_of(path: str, text: str) -> Lang | None:
    lower = path.lower()
    if lower.endswith(_SHELL_SUFFIXES):
        return "shell"
    if lower.endswith((".py", ".pyw")):
        return "python"
    if lower.endswith(_JS_SUFFIXES):
        return "js"
    first = text.split("\n", 1)[0]
    if first.startswith("#!"):
        if "python" in first:
            return "python"
        if any(x in first for x in ("node", "deno", "bun")):
            return "js"
        if first.rstrip().endswith("sh") or any(f"/{x}" in first for x in ("sh", "bash", "zsh")):
            return "shell"
    return None


def summaries_for(plugin: Plugin, ctx: AnalysisContext) -> dict[str, CodeSummary]:
    """Keys are file paths, or ``<hook component id>#command`` for a hook's command string."""
    cached: dict[str, CodeSummary] | None = ctx.cache.get(_CACHE_KEY)
    if cached is not None:
        return cached
    out: dict[str, CodeSummary] = {}
    files = {f.path: f for f in plugin.files}
    seen: set[str] = set()

    def add_file(path: str, referenced: bool, runs: bool) -> None:
        """``runs``: on an exec path, so a file left unread makes the scan incomplete."""
        if path in seen:
            return
        seen.add(path)
        text = ctx.read_text(path)
        if text is None:
            entry = files.get(path)
            reason = "too_large" if entry and entry.skipped_reason in _TOO_LARGE else "unreadable"
            if runs:
                ctx.issues.append(CompletenessIssue(reason=reason, path=path, analyzer="code"))
            return
        lang = language_of(path, text)
        if lang is None and referenced and not (files.get(path) and files[path].is_binary):
            lang = "shell"  # run by a hook with no suffix or shebang: read it as shell
        if lang is None:
            return
        summary = _summarize(lang, path, text)
        if not summary.parsed and runs:
            reason = summary.parse_issue or "parse_failed"
            ctx.issues.append(CompletenessIssue(reason=reason, path=path, analyzer="code"))
        out[path] = summary

    for c in plugin.components:
        if c.kind is ComponentKind.SCRIPT:
            add_file(c.location.path, referenced=False, runs=on_exec_path(c))
        elif c.kind is ComponentKind.HOOK and c.hook and c.hook.command:
            key = c.id + COMMAND_SUFFIX
            out[key] = summarize_shell(key, c.hook.command)
    for c in plugin.components:
        for target in c.exec_targets:
            for path in target.resolved_paths:
                add_file(path, referenced=True, runs=True)
    ctx.cache[_CACHE_KEY] = out
    return out


def _summarize(lang: Lang, path: str, text: str) -> CodeSummary:
    if lang == "shell":
        return summarize_shell(path, text)
    if lang == "python":
        return summarize_python(path, text)
    return summarize_js(path, text)


def owner(plugin: Plugin, key: str) -> Component | None:
    """The component a summary belongs to."""
    if key.endswith(COMMAND_SUFFIX):
        cid = key[: -len(COMMAND_SUFFIX)]
        return next((c for c in plugin.components if c.id == cid), None)
    script = next(
        (c for c in plugin.components if c.kind is ComponentKind.SCRIPT and c.location.path == key),
        None,
    )
    if script is not None:
        return script
    # A file run by a component but not classified as a script (no suffix, binary, too large).
    return next(
        (c for c in plugin.components for t in c.exec_targets if key in t.resolved_paths), None
    )


def on_exec_path(c: Component) -> bool:
    """Run by something: referenced by a hook, command or server, or loaded by a client."""
    return bool(c.referenced_by) or any(r != Reach.NOT_LOADED for r in c.loaded_by.values())


def is_launch(summary: CodeSummary, call: Call) -> bool:
    """A call that starts another process."""
    name = call.name
    if summary.language == "shell":
        return name in shell._INTERP
    if summary.language == "python":
        return name in python._SHELL_CALLS or name.startswith(("os.exec", "os.spawn"))
    last = name.rsplit(".", 1)[-1]
    return (name.startswith("child_process.") and last in js._SHELL_FNS) or name in js._SHELL_OTHER
