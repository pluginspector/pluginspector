"""Follow what loaded components point at.

A client loads a skill; the skill says "run `scripts/prep.sh`"; that script imports
`helper.py`. None of the last two is loaded by the client itself, yet both run. This pass
walks those mentions, so a file is only called inert when nothing that loads leads to it.
"""

from __future__ import annotations

import os
import posixpath
import re
from collections import deque
from collections.abc import Callable, Iterator
from pathlib import Path

from pluginspector.models import Component, ComponentKind, ExecTarget, Platform, Plugin, Reach
from pluginspector.reach.runners import Runners, Started

BEHIND_RUNNER = "runner"  # ExecTarget.origin: a line of package.json, a makefile, ...
RUN_AS_SCRIPT = "run_as_script"  # component metadata: a shell is told to run this file
MAX_FOLLOWED = 2000  # files reached per plugin; a bound, not a budget anyone should meet

_PROSE = {
    ComponentKind.SKILL,
    ComponentKind.COMMAND,
    ComponentKind.AGENT,
    ComponentKind.MODE,
    ComponentKind.RULE,
    ComponentKind.WORKFLOW,
    ComponentKind.OUTPUT_STYLE,
    ComponentKind.CONTEXT_FILE,
    ComponentKind.DOC,
}
# What following a mention may reach. Manifests, hooks, servers and skills load only as clients
# say they do: a skill that names another skill's file does not load it.
_FOLLOWED = {
    ComponentKind.SCRIPT,
    ComponentKind.BINARY,
    ComponentKind.DOC,
    ComponentKind.ASSET,
}
# Every alternative starts at a word's first character: on one long word, trying each position
# in turn would take quadratic time.
_TOKEN = re.compile(
    r"(?<![\w.@+~/\\-])(?:"
    r"[\w.-]+/(?![\w/.*])"
    r"|[\w.@+~-]*(?:[/\\][\w.@+~-]+)+/?"
    r"|[\w@+-][\w.@+-]*\.[A-Za-z]\w{0,9}\b"
    r")"
)
_VAR_PREFIX = re.compile(r"\$\{?\w+\}?[\"']?[/\\]|\$\([^()\n]{0,80}\)[\"']?[/\\]")
_PY_IMPORT = re.compile(
    r"(?m)^[ \t]*(?:from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+([\w, \t*]+)|import[ \t]+([\w., \t]+))"
)
_JS_IMPORT = re.compile(
    r"""(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["'](\.{1,2}/[^"'\n]+)["']"""
)
_JS_SUFFIXES = ("", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".json",
                "/index.js", "/index.mjs", "/index.ts")  # fmt: skip
_CODE_EXT = (".py", ".pyw", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx",
             ".sh", ".bash", ".zsh", ".ksh", ".ps1", ".psm1", ".bat", ".cmd", ".rb", ".pl",
             ".pm", ".php", ".lua", ".go", ".awk", ".r", ".tcl", ".ipynb")  # fmt: skip


def _join(base: str, rel: str) -> str | None:
    path = posixpath.normpath(posixpath.join(base, rel.replace("\\", "/")))
    return None if path.startswith(("../", "/")) or path in ("..", ".") else path


def mentions(text: str) -> Iterator[str]:
    """Path-like words in ``text``, with a leading variable or ``$(...)`` folder removed."""
    seen: set[str] = set()
    for m in _TOKEN.finditer(_VAR_PREFIX.sub(" ", text)):
        token = m.group(0).rstrip(".")
        if token and token not in seen:
            seen.add(token)
            yield token


def _imports(path: str, text: str) -> Iterator[str]:
    base = posixpath.dirname(path)
    lower = path.lower()
    if lower.endswith((".py", ".pyw")) or "python" in text.split("\n", 1)[0]:
        for m in _PY_IMPORT.finditer(text):
            if m.group(3):
                modules = [n.split(" as ")[0].strip() for n in m.group(3).split(",")]
                start = base
            else:
                dots = len(m.group(1)) - len(m.group(1).lstrip("."))
                module = m.group(1)[dots:]
                start = base
                for _ in range(max(0, dots - 1)):
                    start = posixpath.dirname(start)
                names = [n.split(" as ")[0].strip() for n in m.group(2).split(",")]
                prefix = f"{module}." if module else ""
                modules = [module, *(prefix + n for n in names if n != "*")]
            for module in modules:
                rel = module.replace(".", "/")
                if rel:
                    for suffix in (".py", "/__init__.py"):
                        if (p := _join(start, rel + suffix)) is not None:
                            yield p
    else:
        for m in _JS_IMPORT.finditer(text):
            spec = m.group(1)
            for suffix in _JS_SUFFIXES:
                if (p := _join(base, spec + suffix)) is not None:
                    yield p
            stem, ext = posixpath.splitext(spec)  # `./x.js` written for a file `x.ts`
            if ext in (".js", ".mjs") and (p := _join(base, f"{stem}.ts")) is not None:
                yield p


class Follower:
    def __init__(self, plugin: Plugin, folder: Path) -> None:
        root = Path(os.path.realpath(folder))
        self.root = root
        self.files = {f.path: f for f in plugin.files if not f.is_symlink and not f.skipped_reason}
        self.by_path: dict[str, list[Component]] = {}
        for c in plugin.components:
            if c.metadata.get("inline_field") is None:
                self.by_path.setdefault(c.location.path, []).append(c)
        self.dirs: dict[str, list[str]] = {}
        for path in self.files:
            self.dirs.setdefault(posixpath.dirname(path), []).append(path)
        self._refs: dict[str, list[str]] = {}
        every = (f.path for f in plugin.files if not f.is_symlink)
        self.runners = Runners(every, self.read, str(root))

    def read(self, path: str) -> str:
        entry = self.files.get(path)
        if entry is None or entry.is_binary:
            return ""
        try:
            return (self.root / path).read_text("utf-8", errors="replace")
        except OSError:
            return ""

    def _resolve(self, token: str, bases: list[str], prose: bool) -> Iterator[str]:
        for base in bases:
            p = _join(base, token)
            if p is None:
                continue
            if p in self.files:
                yield p
                return
            # "the scripts in `scripts/`" names every script directly inside it.
            if prose and token.endswith("/") and p in self.dirs:
                yield from (f for f in self.dirs[p] if f.lower().endswith(_CODE_EXT))
                return

    def _ran_as_script(self, path: str, token: str, text: str) -> bool:
        """`bash lib/go`, `source notes.txt`: a shell runs the file, whatever it is called."""
        if path.lower().endswith(_CODE_EXT):
            return False
        run = r"(?:\b(?:ba|z|da|k)?sh|\bsource|(?:^|[;&|\n])\s*\.)\s+(?:<\s*)?[^\s;&|]*"
        piped = rf"{re.escape(token)}[\"']?\s*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"
        folder = r"(?:\"?\$\([^()\n]*(?:\([^()\n]*\))?[^()\n]*\)\"?)?[^\s;&|]*"
        if not re.search(rf"{run}{folder}{re.escape(token)}(?![\w/])|{piped}", text):
            return False
        for c in self.by_path.get(path, []):
            if c.kind in (ComponentKind.ASSET, ComponentKind.DOC):
                c.kind = ComponentKind.SCRIPT
                c.metadata[RUN_AS_SCRIPT] = True
        return True

    def references(self, c: Component) -> list[str]:
        path = c.location.path
        if path in self._refs:
            return self._refs[path]
        here = posixpath.dirname(path)
        bases = [here, ""]
        out: list[str] = []
        if c.kind in _PROSE:
            # A skill's own folder is the base for files its references mention, too.
            parts = path.split("/")
            if "skills" in parts[:-1]:
                i = len(parts) - 2 - parts[:-1][::-1].index("skills")
                bases.insert(1, "/".join(parts[: i + 2]))
            texts = [b.text for b in c.text_blocks if b.location.path == path]
            if not texts:
                texts = [self.read(path)]
            for text in texts:
                for token in mentions(text):
                    found = list(self._resolve(token, bases, prose=True))
                    for p in found:
                        self._ran_as_script(p, token, text)
                    out.extend(found)
                out += add_started(c, self.runners.follow_code(text, bases, prose=True))
        elif c.kind in (ComponentKind.SCRIPT, ComponentKind.ASSET):
            text = self.read(path)
            out.extend(p for p in _imports(path, text) if p in self.files)
            for token in mentions(text):
                # In code only another program counts: a data file it reads does not run.
                for p in self._resolve(token, bases, prose=False):
                    code = p.lower().endswith(_CODE_EXT) and not p.lower().endswith(".d.ts")
                    if code or self._ran_as_script(p, token, text):
                        out.append(p)
            shell = path.lower().endswith(
                (".sh", ".bash", ".zsh", ".ksh")
            ) or not path.lower().endswith(_CODE_EXT)
            out += add_started(
                c,
                self.runners.follow(text, bases)
                if shell
                else self.runners.follow_code(text, bases, prose=False),
            )
        self._refs[path] = [p for p in dict.fromkeys(out) if p != path]
        return self._refs[path]


def add_started(c: Component, started: list[Started]) -> list[str]:
    """Record the command lines behind a runner on ``c``; returns the files they run."""
    known = {t.command for t in c.exec_targets if t.origin == BEHIND_RUNNER}
    for s in started:
        if s.line not in known:
            known.add(s.line)
            c.exec_targets.append(
                ExecTarget(
                    origin=BEHIND_RUNNER, command=s.line, argv=s.argv, resolved_paths=s.files
                )
            )
    return [p for s in started for p in s.files]


def follow_references(
    plugin: Plugin, walker: Follower, raise_reach: Callable[[Component, Platform, Reach], None]
) -> None:
    """Raise every file a loaded component leads to, to the reach of what leads there."""
    if not plugin.manifests:
        return  # everything is assumed loaded already
    for platform in sorted(plugin.targets):
        for reach in (Reach.AUTO_RUN, Reach.ON_DEMAND):
            queue = deque(
                c
                for c in plugin.components
                if c.loaded_by.get(platform) == reach
                and (c.kind in _PROSE or c.kind is ComponentKind.SCRIPT)
            )
            seen = {c.id for c in queue}
            while queue and len(seen) < MAX_FOLLOWED + len(plugin.components):
                c = queue.popleft()
                for path in walker.references(c):
                    for target in walker.by_path.get(path, []):
                        if target.kind not in _FOLLOWED or target.id in seen:
                            continue
                        seen.add(target.id)
                        # Prose is read on demand even when it is named by something automatic.
                        level = reach if target.kind is not ComponentKind.DOC else Reach.ON_DEMAND
                        raise_reach(target, platform, level)
                        if c.id not in target.referenced_by:
                            target.referenced_by.append(c.id)
                        queue.append(target)
