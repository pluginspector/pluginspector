"""Find the code behind a runner: `npm start`, `bun run x`, `make x`, `python -m x`.

Such a command names no file. The command that really runs is a line in `package.json`,
`deno.json`, `composer.json`, a makefile or `pyproject.toml`, or a file with a fixed name in the
folder. The folder is not always certain, so every folder the command could mean is looked in.
"""

from __future__ import annotations

import posixpath
import re
import shlex
import tomllib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any

import yaml

from pluginspector.parse.jsonc import loads_jsonc
from pluginspector.parse.mcp import prog_name
from pluginspector.parse.safe_yaml import load_yaml

MAX_DEPTH = 6  # scripts that call scripts
MAX_LINES = 60  # followed command lines per starting command
_WINDOW = 200  # characters of code after a runner's name that may hold its arguments

_JS = {"npm", "pnpm", "yarn", "bun", "node", "deno", "npm-run-all", "run-s", "run-p",
       "concurrently", "npx", "bunx", "pnpx"}  # fmt: skip
_MAKE = {"make", "gmake", "just"}
_PY = {"uv", "uvx", "poetry", "pdm", "hatch", "pipx", "rye", "pip"}
_OTHER = {"composer", "go", "cargo", "dotnet", "swift"}
_TASK = {"task", "go-task"}  # Taskfile.yml
_ALL = _JS | _MAKE | _PY | _OTHER | _TASK
_WORKSPACE = {"-w", "--workspace", "--workspaces", "-ws", "--filter", "-F", "-r", "--recursive",
              "workspace", "workspaces"}  # fmt: skip
_TASKFILES = ("Taskfile.yml", "Taskfile.yaml", "taskfile.yml", "taskfile.yaml")
_CONFIG_EXT = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")
_PYTHON = re.compile(r"^(?:python|pypy)[\d.]*w?$|^py$")
_INSTALLS = {"install", "i", "ci", "add", "rebuild"}
_FOLDER_FLAGS = {"--prefix", "-C", "--dir", "--cwd", "--directory", "--project", "--from", "-w",
                 "--workspace", "--filter", "--app", "--manifest-path", "--root"}  # fmt: skip
_MAKEFILES = ("GNUmakefile", "makefile", "Makefile", "justfile", "Justfile", ".justfile")
_BY_INDEX = {  # what a runner starts when it is given a folder
    "node": ("index.js", "index.mjs", "index.cjs"),
    "bun": ("index.ts", "index.tsx", "index.js", "index.mjs"),
    "deno": (),
    "cargo": ("src/main.rs", "build.rs"),
    "dotnet": ("Program.cs",),
    "swift": ("Package.swift",),
}
_VAR = re.compile(r"^(?:\$\{?\w+\}?|\$\w+)/?")
_SUBST = re.compile(r"\$\(((?:[^()]|\([^()]*\))*)\)|`([^`\n]*)`")
_OPERATORS = {";", "&", "&&", "|", "||", "(", ")", "{", "}", "|&", ";;", "!"}
_RUNNER_NAMES = sorted(_ALL, key=len, reverse=True)
_RUNNER = re.compile(
    r"(?<![\w./@-])(?:" + "|".join(map(re.escape, _RUNNER_NAMES)) + r"|python[\d.]*)(?![\w./-])"
)
_FOLDER = re.compile(
    r"(?:\bcd|--(?:prefix|cwd|dir|directory|project)|(?<=\s)-C)[ \t=]+[\"']?([^\s\"'`;&|]+)"
)


@dataclass
class Started:
    """One command line found behind a runner, and the plugin's files it runs."""

    line: str
    argv: list[str]
    files: list[str] = field(default_factory=list)


def _split(line: str) -> list[list[str]]:
    """The simple commands of a shell line, each as its words."""
    inner = [m.group(1) or m.group(2) or "" for m in _SUBST.finditer(line)]
    flat = _SUBST.sub("$_", line.replace("\\\n", " "))
    commands: list[list[str]] = []
    for part in flat.splitlines():
        try:
            lexer = shlex.shlex(part, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            words = list(lexer)
        except ValueError:
            words = part.replace('"', " ").replace("'", " ").split()
        current: list[str] = []
        for word in words:
            if word in _OPERATORS or (word and not word.strip("();<>|&")):
                commands.append(current)
                current = []
            else:
                current.append(word)
        commands.append(current)
    for text in inner:
        commands += _split(text) if text != line else []
    return [c for c in commands if c]


def _join(base: str, rel: str) -> str | None:
    path = posixpath.normpath(posixpath.join(base, rel))
    if path.startswith(("../", "/")) or path == "..":
        return None
    return "" if path == "." else path


def _is_package(path: str) -> bool:
    return posixpath.basename(path) == "package.json" and "node_modules/" not in path


class Runners:
    """Looks up scripts and entry points among a plugin's files."""

    def __init__(self, files: Iterable[str], read: Callable[[str], str], root: str) -> None:
        self.files = set(files)
        self.folders = {""}
        for path in self.files:
            while path := posixpath.dirname(path):
                self.folders.add(path)
        self._read = read
        self._root = root.replace("\\", "/").rstrip("/")
        self._docs: dict[str, dict[str, Any]] = {}

    # --- what the plugin's files say -----------------------------------------------------
    def _doc(self, path: str) -> dict[str, Any]:
        if path not in self._docs:
            doc: Any = {}
            if path in self.files:
                try:
                    text = self._read(path)
                    doc = tomllib.loads(text) if path.endswith(".toml") else loads_jsonc(text)
                except (ValueError, RecursionError):
                    doc = {}
            self._docs[path] = doc if isinstance(doc, dict) else {}
        return self._docs[path]

    def _scripts(self, base: str) -> dict[str, list[str]]:
        """Script name to command lines, from the manifests in ``base``."""
        out: dict[str, list[str]] = {}
        for name, key in (
            ("package.json", "scripts"),
            ("deno.json", "tasks"),
            ("deno.jsonc", "tasks"),
            ("composer.json", "scripts"),
        ):
            table = self._doc(posixpath.join(base, name)).get(key)
            for script, value in table.items() if isinstance(table, dict) else ():
                if isinstance(value, dict):
                    value = value.get("command", "")
                lines = value if isinstance(value, list) else [value]
                out.setdefault(script, []).extend(x for x in lines if isinstance(x, str) and x)
        return out

    def _tasks(self, base: str) -> dict[str, list[str]]:
        """Taskfile.yml: task name to command lines, the tasks it calls written as `task x`."""
        out: dict[str, list[str]] = {}
        for name in _TASKFILES:
            path = posixpath.join(base, name)
            if path not in self.files:
                continue
            try:
                doc = load_yaml(self._read(path))
            except (ValueError, yaml.YAMLError):
                continue
            tasks = doc.get("tasks") if isinstance(doc, dict) else None
            for task, body in tasks.items() if isinstance(tasks, dict) else ():
                table = body if isinstance(body, dict) else {"cmds": body}
                lines: list[str] = []
                for key in ("deps", "cmds", "cmd"):
                    value = table.get(key)
                    for item in value if isinstance(value, list) else [value]:
                        if isinstance(item, dict):
                            call = item.get("task")
                            item = f"task {call}" if call else item.get("cmd")
                        elif key == "deps" and item:
                            item = f"task {item}"
                        if isinstance(item, str):
                            lines.append(item)
                out.setdefault(str(task), []).extend(lines)
        return out

    def _targets(self, base: str, extra: list[str]) -> dict[str, tuple[list[str], list[str]]]:
        """Makefile target to (targets it needs, recipe lines). The first one is also ``""``."""
        out: dict[str, tuple[list[str], list[str]]] = {}
        for path in [*extra, *(posixpath.join(base, name) for name in _MAKEFILES)]:
            name = posixpath.basename(path)
            if path not in self.files:
                continue
            current: list[str] = []
            for raw in self._read(path).replace("\\\n", " ").splitlines():
                if raw[:1] in (" ", "\t"):
                    for target in current:
                        out[target][1].append(raw.strip().lstrip("@-+"))
                    continue
                m = re.match(r"^@?([^\s:=#][^:=#]*?)\s*::?(?!=)\s*([^#;]*)(?:;(.*))?", raw)
                if m is None or m.group(1) == ".PHONY":
                    if raw.strip() and not raw.startswith("#"):
                        current = []
                    continue
                names = m.group(1).split() if "just" not in name.lower() else m.group(1).split()[:1]
                current = names
                for target in names:
                    needs, recipe = out.setdefault(target, ([], []))
                    needs += m.group(2).split()
                    if m.group(3):
                        recipe.append(m.group(3).strip())
                if names and "" not in out and not names[0].startswith("."):
                    out[""] = ([names[0]], [])
        return out

    def _module(self, base: str, name: str) -> Iterator[str]:
        rel = name.split(":")[0].split("[")[0].strip().replace(".", "/")
        for folder in (base, _join(base, "src")):
            if folder is None or not rel:
                continue
            for suffix in (".py", "/__main__.py", "/__init__.py"):
                if (path := posixpath.join(folder, rel + suffix)) in self.files:
                    yield path

    def _entry_points(self, base: str, names: set[str] | None) -> Iterator[str]:
        """Files behind the programs `pyproject.toml` declares; ``None``: all of them."""
        doc = self._doc(posixpath.join(base, "pyproject.toml"))
        tool = doc.get("tool")
        poetry = tool.get("poetry") if isinstance(tool, dict) else None
        for table in (doc.get("project"), poetry):
            scripts = table.get("scripts") if isinstance(table, dict) else None
            for name, value in scripts.items() if isinstance(scripts, dict) else ():
                if isinstance(value, dict):
                    value = value.get("callable") or value.get("reference")
                if isinstance(value, str) and (names is None or name in names):
                    yield from self._module(base, value)

    def _package_entry(self, base: str) -> Iterator[str]:
        """What `node FOLDER` and `npx FOLDER` start."""
        doc = self._doc(posixpath.join(base, "package.json"))
        bins = doc.get("bin")
        values = [doc.get("main"), doc.get("module")]
        values += list(bins.values()) if isinstance(bins, dict) else [bins]
        for value in values:
            if isinstance(value, str) and (path := _join(base, value)) is not None:
                for suffix in ("", ".js", "/index.js"):
                    if path + suffix in self.files:
                        yield path + suffix
                        break

    # --- commands --------------------------------------------------------------------------
    def _local(self, word: str) -> str:
        """``word`` as a path from a folder of the plugin, without a variable in front."""
        word = word.replace("\\", "/")
        if self._root and (word == self._root or word.startswith(self._root + "/")):
            return "/" + (word[len(self._root) :].strip("/"))
        stripped = _VAR.sub("", word)
        return stripped or "."

    def folders_named(self, word: str, bases: list[str]) -> list[str]:
        local = self._local(word)
        tries = [local[1:]] if local.startswith("/") else [_join(b, local) for b in bases]
        return [p for p in tries if p is not None and p in self.folders]

    def files_named(self, word: str, bases: list[str]) -> list[str]:
        local = self._local(word)
        tries = [local[1:]] if local.startswith("/") else [_join(b, local) for b in bases]
        return [p for p in tries if p and p in self.files]

    def follow(self, command: str, bases: Iterable[str]) -> list[Started]:
        """The command lines and files behind the runners in ``command``."""
        out: list[Started] = []
        self._follow(_split(command), list(dict.fromkeys(bases)), out, set(), 0)
        return out

    def follow_code(self, text: str, bases: Iterable[str], prose: bool) -> list[Started]:
        """The same for program code or instructions, where a command is not on a shell line."""
        found = list(dict.fromkeys(bases))
        for m in _FOLDER.finditer(text):
            found += [p for p in self.folders_named(m.group(1), found) if p not in found]
        out: list[Started] = []
        seen: set[tuple[str, str]] = set()
        for m in _RUNNER.finditer(text):
            window = text[m.start() : m.start() + _WINDOW]
            if prose:
                window = re.split(r"[\n`]", window, maxsplit=1)[0]
            words = re.sub(r"""["'`,\[\](){};]""", " ", window).split()[:12]
            self._follow([words], found, out, seen, 0)
        return out

    def _follow(
        self,
        commands: list[list[str]],
        bases: list[str],
        out: list[Started],
        seen: set[tuple[str, str]],
        depth: int,
    ) -> None:
        if depth > MAX_DEPTH:
            return
        for words in commands:
            while words and ("=" in words[0] and not words[0].startswith("-")):
                words = words[1:]  # X=1 npm start
            if not words:
                continue
            if words[0] in ("cd", "pushd") and len(words) > 1:
                bases = [*self.folders_named(words[-1], bases), *bases]
                bases = list(dict.fromkeys(bases))
                continue
            at = next((i for i, w in enumerate(words) if self._runs(w)), None)
            if at is None:
                for word in words[1:]:  # sh -c "npm start"
                    if " " in word.strip():
                        self._follow(_split(word), bases, out, seen, depth + 1)
                continue
            self._command(prog_name(words[at]), words, at, bases, out, seen, depth)

    def _runs(self, word: str) -> bool:
        name = prog_name(word)
        return name in _ALL or _PYTHON.match(name) is not None

    def _command(
        self,
        prog: str,
        words: list[str],
        at: int,
        bases: list[str],
        out: list[Started],
        seen: set[tuple[str, str]],
        depth: int,
    ) -> None:
        args = words[at + 1 :]
        named: list[str] = []
        plain: list[str] = []
        flag = ""
        for word in args:
            name, eq, value = word.partition("=")
            if eq and name in _FOLDER_FLAGS:
                named += self.folders_named(value, bases)
            elif flag in _FOLDER_FLAGS and (folders := self.folders_named(word, bases)):
                named += folders
            else:
                plain.append(word)
            flag = word
        if prog in _JS and _WORKSPACE & {w.partition("=")[0] for w in args}:
            named += sorted(posixpath.dirname(f) for f in self.files if _is_package(f))
        look = list(dict.fromkeys([*named, *bases]))
        files: list[str] = []

        # Files named from a folder given with a flag: `uv run --directory srv main.py`.
        for word in plain:
            if "." in word or "/" in word:
                files += self.files_named(word, look)

        # A folder as the program: `node srv`, `npx .`, `go run ./cmd`.
        folders = [f for w in plain if not w.startswith("-") for f in self._folder_arg(w, look)]
        if prog in ("uvx", "pipx", "npx", "bunx", "pnpx", "cargo", "dotnet", "swift"):
            folders += named or ([""] if prog in ("cargo", "dotnet", "swift") else [])
        if prog in ("cargo", "dotnet", "swift"):
            folders += bases
        for folder in dict.fromkeys(folders):
            files += self._start_of(prog, folder)

        names = {w.removeprefix("npm:") for w in plain if not w.startswith("-")}
        names |= {w.partition("=")[2] for w in plain if w.startswith("--run=")}
        if _PYTHON.match(prog) or prog in _PY:
            modules = [b for a, b in zip(args, args[1:], strict=False) if a in ("-m", "--module")]
            for base in look:
                for module in modules:
                    files += self._module(base, module)
                files += self._entry_points(base, names)
        if files:
            line = shlex.join(words)
            if not any(s.line == line for s in out):
                out.append(Started(line, words, list(dict.fromkeys(files))))

        for base in look:
            for line in self._lines(prog, base, names, plain):
                if (base, line) in seen or len(out) >= MAX_LINES:
                    continue
                seen.add((base, line))
                commands = _split(line)
                here = [base]
                paths: list[str] = []
                for command in commands:
                    # `vite` runs vite.config.js without naming it.
                    paths += [
                        path
                        for ext in _CONFIG_EXT
                        for word in command[:3]
                        if (path := posixpath.join(base, f"{word}.config{ext}")) in self.files
                    ]
                    if command[0] in ("cd", "pushd") and len(command) > 1:
                        here = [*self.folders_named(command[-1], here), *here]
                    for word in command:
                        paths += self.files_named(word, here)
                argv = [w for c in commands for w in c]
                out.append(Started(line, argv, list(dict.fromkeys(paths))))
                self._follow(commands, [base], out, seen, depth + 1)
        for word in plain:  # concurrently "node a.js" "npm run b"
            if " " in word.strip():
                parts = _split(word)
                paths = [p for c in parts for w in c for p in self.files_named(w, look)]
                if paths and not any(s.line == word for s in out):
                    argv = [w for c in parts for w in c]
                    out.append(Started(word, argv, list(dict.fromkeys(paths))))
                self._follow(parts, look, out, seen, depth + 1)

    def _folder_arg(self, word: str, look: list[str]) -> list[str]:
        local = self._local(word)
        # A bare word is a script's name far more often than a folder's.
        return self.folders_named(word, look) if local[0] in "./" or "/" in word else []

    def _start_of(self, prog: str, folder: str) -> Iterator[str]:
        if prog in _JS:
            yield from self._package_entry(folder)
        elif prog in _PY:
            yield from self._entry_points(folder, None)
        names: tuple[str, ...] = _BY_INDEX.get(prog, ())
        if _PYTHON.match(prog):
            names = ("__main__.py",)
        elif prog in _PY:
            names = ("setup.py", "__main__.py")
        for name in names:
            if (path := posixpath.join(folder, name)) in self.files:
                yield path
        if prog == "go":
            yield from sorted(
                f for f in self.files if posixpath.dirname(f) == folder and f.endswith(".go")
            )

    def _lines(self, prog: str, base: str, names: set[str], plain: list[str]) -> Iterator[str]:
        """The command lines a runner takes from the manifests in ``base``."""
        if prog in _MAKE:
            given = [
                f
                for flag, word in zip(plain, plain[1:], strict=False)
                if flag in ("-f", "--file", "--makefile", "--justfile")
                for f in self.files_named(word, [base])
            ]
            targets = self._targets(base, given)
            queue = [n for n in names if n in targets] or [""]
            done: set[str] = set()
            while queue:
                target = queue.pop(0)
                if target in done or target not in targets:
                    continue
                done.add(target)
                needs, recipe = targets[target]
                queue += needs
                yield from recipe
            return
        if prog not in _JS | _TASK and prog != "composer":
            return
        if prog in _TASK:
            scripts = self._tasks(base)
            names = names or {"default"}
        else:
            scripts = self._scripts(base)
        # `npm run $X`: which script is not known, so it can be any of them.
        unknown = any("$" in n and "/" not in n for n in names)
        wanted = [s for s in scripts if unknown or any(s == n or fnmatchcase(s, n) for n in names)]
        installs = bool(names & _INSTALLS) or (prog == "yarn" and not names)
        if installs:
            wanted += ["preinstall", "install", "postinstall", "prepare", "post-install-cmd"]
        if prog in ("npm", "pnpm", "yarn") and "restart" in names:
            wanted += ["stop", "start"]
        for name in dict.fromkeys(wanted):
            for each in (f"pre{name}", name, f"post{name}"):
                yield from scripts.get(each, ())
        if prog in ("npm", "pnpm") and "start" in names and "start" not in scripts:
            yield "node server.js"  # what npm does by itself
