"""Every code file and hook command of a plugin, summarized once per scan."""

from __future__ import annotations

import re
import shlex
from typing import Literal

from pluginspector.analyzers.context import AnalysisContext
from pluginspector.code import js, python, shell
from pluginspector.code.common import assembled_key_path
from pluginspector.code.js import summarize_js
from pluginspector.code.lexical import (
    BY_PROGRAM,
    LexicalLang,
    language_by_name,
    language_by_shebang,
    summarize_lexical,
)
from pluginspector.code.model import Call, CodeSummary, Source
from pluginspector.code.python import summarize_python
from pluginspector.code.shell import summarize_shell
from pluginspector.ir.components import HEADERS_HELPER
from pluginspector.models import CompletenessIssue, Component, ComponentKind, Plugin, Reach
from pluginspector.parse.jsonc import loads_jsonc
from pluginspector.parse.mcp import prog_name
from pluginspector.reach.references import BEHIND_RUNNER, RUN_AS_SCRIPT

COMMAND_SUFFIX = "#command"
_CACHE_KEY = "code.summaries"
_SHELL_SUFFIXES = (".sh", ".bash", ".zsh", ".ksh")
_JS_SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")
_TOO_LARGE = ("file_too_large", "total_size_limit")

Lang = Literal["shell", "python", "js"] | LexicalLang
_SHELL_PROGRAMS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "source", "."}
_PROGRAM_LANG: dict[str, Lang] = {"python": "python", "node": "js", "deno": "js", "bun": "js"}
# Suffixes that are plainly not something this scanner can read as shell.
_DATA_SUFFIXES = (
    ".json", ".md", ".txt", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".csv",
    ".html", ".css", ".svg", ".xml", ".lock", ".log",
)  # fmt: skip


# `cargo run --manifest-path x/Cargo.toml` compiles and runs code no reader here covers.
_BUILD_FILE = re.compile(
    r"(?:^|/)(?:Cargo\.toml|Package\.swift|pom\.xml|build\.gradle|\w+\.csproj)"
)


# These start code named in build files that no reader here covers.
_BUILD_TOOLS = {
    "gradle", "gradlew", "mvn", "mvnw", "ant", "sbt", "nx", "turbo", "lerna", "moon", "bazel",
    "bazelisk", "buck", "buck2", "pants", "rake", "bundle", "mix", "mise", "invoke", "inv",
    "tox", "nox", "cmake", "ninja", "meson", "zig", "stack", "cabal", "lein", "gulp", "grunt",
}  # fmt: skip


def language_of(path: str, text: str) -> Lang | None:
    lower = path.lower()
    if lower.endswith(_SHELL_SUFFIXES):
        return "shell"
    if lower.endswith((".py", ".pyw", ".ipynb")):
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
    return language_by_name(path) or language_by_shebang(first)


def _program_of(word: str) -> str:
    name = word.replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")
    return name.rstrip("0123456789.")


def _program_lang(name: str) -> Lang | None:
    if name in _SHELL_PROGRAMS:
        return "shell"
    return _PROGRAM_LANG.get(name) or BY_PROGRAM.get(name)


def _names(word: str, path: str) -> bool:
    """`word` names `path`: in full, or from the folder a variable or the client stands for."""
    word = word.replace("\\", "/")
    tail = re.sub(r"^(?:\$\{?\w+\}?|\.)/", "", word)
    return word.endswith(path) or (bool(tail) and path.endswith(f"/{tail}"))


def script_language(argv: list[str], path: str) -> tuple[bool, Lang | None]:
    """Whether ``argv`` runs ``path`` as a program, and in which language.

    The file's name proves nothing: `bash notes.txt` runs notes.txt. A file that is only an
    argument (`python3 build.py config.yaml`) is not a program.
    """
    at = next((i for i, w in enumerate(argv) if _names(w, path)), None)
    if at is None:
        return True, None
    # `cat notes.txt | bash`
    for i in range(at + 1, len(argv) - 1):
        if argv[i] == "|" and (lang := _program_lang(_program_of(argv[i + 1]))):
            return True, lang
    # The nearest program before the file, past wrappers such as `timeout 5` and `env X=1`.
    between = 0
    for word in reversed(argv[:at]):
        if lang := _program_lang(_program_of(word)):
            return between == 0, lang
        if not word.startswith("-") and word not in ("<", "run"):
            between += 1
    return at == 0, "shell" if at == 0 else None


def notebook_code(text: str) -> str:
    """A notebook's code cells as one Python program; ``!command`` lines become shell calls."""
    try:
        cells = loads_jsonc(text).get("cells", [])
    except (ValueError, AttributeError):
        return text  # not a notebook: the parser reports it
    out = []
    for cell in cells if isinstance(cells, list) else []:
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        source = cell.get("source", "")
        body = "".join(map(str, source)) if isinstance(source, list) else str(source)
        if body.startswith(("%%bash", "%%sh")):
            out.append(f"import os; os.system({body.partition(chr(10))[2]!r})")
            continue
        for line in body.splitlines():
            m = re.match(r"(\s*)(?:!|%(?:sx|system)\s)(.*)", line)
            if m:
                line = f"{m.group(1)}import os; os.system({m.group(2)!r})"
            elif line.lstrip().startswith("%"):
                line = "pass"
            out.append(line)
    return "\n".join(out) + "\n"


def command_text(c: Component) -> str | None:
    """The command lines a component runs, with those behind `npm start` and the like."""
    lines = [t.command for t in c.exec_targets if t.origin == BEHIND_RUNNER]
    if c.kind is ComponentKind.HOOK:
        lines[:0] = [c.hook.command] if c.hook and c.hook.command else []
    elif c.kind in (ComponentKind.MCP_SERVER, ComponentKind.LSP):
        lines[:0] = [
            t.command if t.origin == HEADERS_HELPER else shlex.join(t.argv)
            for t in c.exec_targets
            if t.argv and t.origin != BEHIND_RUNNER
        ]
    return "\n".join(lines) or None


def summaries_for(plugin: Plugin, ctx: AnalysisContext) -> dict[str, CodeSummary]:
    """Keys are file paths, or ``<hook component id>#command`` for a hook's command string."""
    cached: dict[str, CodeSummary] | None = ctx.cache.get(_CACHE_KEY)
    if cached is not None:
        return cached
    out: dict[str, CodeSummary] = {}
    files = {f.path: f for f in plugin.files}
    seen: set[str] = set()

    def add_file(path: str, argv: list[str] | None, runs: bool) -> None:
        """``runs``: on an exec path, so a file left unread makes the scan incomplete."""
        declares = path.lower().endswith((".d.ts", ".d.mts", ".d.cts")) and not runs
        if path in seen or declares:
            return  # type declarations nobody runs or imports
        seen.add(path)
        text = ctx.read_text(path)
        if text is None:
            entry = files.get(path)
            reason = "too_large" if entry and entry.skipped_reason in _TOO_LARGE else "unreadable"
            if runs:
                ctx.issues.append(CompletenessIssue(reason=reason, path=path, analyzer="code"))
            return
        lang = language_of(path, text)
        binary = path in files and files[path].is_binary
        is_program = False
        if lang is None and argv is not None and not binary:
            is_program, said = script_language(argv, path)
            lang = said if is_program else None
            builds = _BUILD_FILE.search(path) is not None
            if not is_program and not builds and path.lower().endswith(_DATA_SUFFIXES):
                return
        elif path in ran_by_script and lang is None and not binary:
            lang = "shell"
        elif lang is None and runs and not binary and "." not in path.rsplit("/", 1)[-1]:
            lang = "shell"  # no suffix, no shebang: the shell that starts it reads it
        if lang is None:
            builds = _BUILD_FILE.search(path) is not None and argv is not None
            is_data = path.lower().endswith(_DATA_SUFFIXES) and not builds
            if runs and not binary and not is_data:
                # It runs and nothing here can read it: say so rather than call it clean.
                ctx.issues.append(
                    CompletenessIssue(reason="unsupported_language", path=path, analyzer="code")
                )
            return
        summary = _summarize(lang, path, text)
        if not summary.parsed and runs:
            reason = summary.parse_issue or "parse_failed"
            ctx.issues.append(CompletenessIssue(reason=reason, path=path, analyzer="code"))
        out[path] = summary

    ran_by_script = {
        c.location.path for c in plugin.components if c.metadata.get(RUN_AS_SCRIPT) is True
    }
    argv_of = {
        p: t.argv for c in plugin.components for t in c.exec_targets for p in t.resolved_paths
    }
    for c in plugin.components:
        if c.kind is ComponentKind.SCRIPT:
            add_file(c.location.path, argv=argv_of.get(c.location.path), runs=on_exec_path(c))
        if command := command_text(c):
            key = c.id + COMMAND_SUFFIX
            powershell = c.hook is not None and c.hook.shell == "powershell"
            out[key] = (
                summarize_lexical(key, command, "powershell")
                if powershell
                else summarize_shell(key, command)
            )
    for c in plugin.components:
        for target in c.exec_targets:
            for path in target.resolved_paths:
                add_file(path, argv=target.argv, runs=True)
    for c in plugin.components:
        if c.kind in (ComponentKind.HOOK, ComponentKind.MCP_SERVER) and on_exec_path(c):
            for target in c.exec_targets:
                here = target.cwd or "${" in " ".join(target.argv)  # it builds the plugin's folder
                tool = next((w for w in target.argv if prog_name(w) in _BUILD_TOOLS), None)
                if tool and here and not target.resolved_paths:
                    ctx.issues.append(
                        CompletenessIssue(
                            reason="unsupported_language",
                            path=c.location.path,
                            detail=f"{prog_name(tool)} starts code that is not followed",
                            analyzer="code",
                        )
                    )
    ctx.cache[_CACHE_KEY] = out
    return out


def _summarize(lang: Lang, path: str, text: str) -> CodeSummary:
    summary = _read(lang, path, text)
    if Source.CREDENTIAL_FILE not in summary.sources and assembled_key_path(text):
        summary.sources.add(Source.CREDENTIAL_FILE)
        summary.assembled = True
    return summary


def _read(lang: Lang, path: str, text: str) -> CodeSummary:
    if lang == "shell":
        return summarize_shell(path, text)
    if lang == "python":
        return summarize_python(path, notebook_code(text) if path.endswith(".ipynb") else text)
    if lang == "js":
        return summarize_js(path, text)
    return summarize_lexical(path, text, lang)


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
    if summary.language not in ("javascript", "typescript"):
        return name == "shell"
    last = name.rsplit(".", 1)[-1]
    return (name.startswith("child_process.") and last in js._SHELL_FNS) or name in js._SHELL_OTHER
