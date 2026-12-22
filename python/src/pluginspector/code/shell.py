"""Shell scripts and hook commands, summarized from a tree-sitter-bash parse. Nothing is run."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

import tree_sitter_bash
from tree_sitter import Language, Node, Tree

from pluginspector.code import treesitter
from pluginspector.code.common import (
    find_urls,
    host_of,
    is_host,
    read_source,
    var_source,
    write_sink,
)
from pluginspector.code.model import (
    DYNAMIC,
    MAX_CALL_TEXT,
    Call,
    CodeSummary,
    Flow,
    Sink,
    Source,
)

ShellAst = Tree

_LANG = Language(tree_sitter_bash.language())
MAX_DEPTH = 150  # the walk recurses; deeper trees are recorded as parse_failed
MAX_CALLS = 1000

_FETCH = {"curl", "wget", "iwr", "invoke-webrequest", "irm", "invoke-restmethod", "http", "https"}
_NET = _FETCH | {"nc", "ncat", "netcat", "ssh", "scp", "sftp", "rsync", "telnet", "socat", "ftp"}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "ash"}
_INTERP = _SHELLS | {
    "python",
    "python3",
    "node",
    "perl",
    "ruby",
    "pwsh",
    "powershell",
    "deno",
    "bun",
}
_EVALS = {"eval", "iex", "invoke-expression", "source", "."}
_CODE_FLAGS = {"-c", "-e", "--eval", "-command", "-encodedcommand", "-p"}
_STDIN_READERS = {"cat", "jq", "head", "tail", "tr", "sed", "awk", "grep", "base64", "xxd", "tee"}
_FILE_READERS = _STDIN_READERS | {"tar", "zip", "gzip", "openssl", "less", "more", "cp", "strings"}
_ENV_DUMPERS = {"env", "printenv", "export", "set", "declare"}
_WRAPPERS = {"sudo", "doas", "nohup", "exec", "command", "time", "nice", "env", "xargs", "stdbuf"}
_WRAPPER_VALUE_OPTS = {"-u", "-g", "-C", "-D", "-n", "-I", "-P", "-L", "-d", "-E", "-s", "-o", "-i"}
_CURL_VALUE_OPTS = {
    "-o",
    "--output",
    "-H",
    "--header",
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "-u",
    "--user",
    "-A",
    "-e",
    "-x",
    "-T",
    "-F",
    "-X",
    "-w",
    "-O",
    "--output-document",
}
_NC_VALUE_OPTS = {"-p", "-s", "-w", "-e", "-c", "-i", "-q", "-x"}
_RM_DANGER = {
    "/",
    "/*",
    "~",
    "~/",
    "~/*",
    "$HOME",
    "${HOME}",
    "$HOME/",
    "${HOME}/",
    "$HOME/*",
    "${HOME}/*",
}
_CHMOD_DANGER = re.compile(r"^(?:0?777|[ugoa]*\+rwx|a=rwx|[ugoa]*\+[rwx]*s[rwx]*|[2-7][0-7]{3})$")
_WRITE_OPS = (">", ">>", ">|", "&>", "&>>")
_SUBST = ("command_substitution", "process_substitution")


def parse_shell(text: str, timeout_ms: int = 2000) -> ShellAst | None:
    """Parse with a time cap; None on timeout, too deep a tree, or a mostly-broken parse."""
    return treesitter.parse(_LANG, text, timeout_ms, MAX_DEPTH)


def _text(node: Node) -> str:
    return (node.text or b"").decode("utf-8", errors="replace")


def _literal(node: Node) -> str | None:
    """The value of an argument written as a literal; None if any part is computed."""
    t = node.type
    if t in ("word", "number"):
        return _text(node)
    if t == "raw_string":
        return _text(node)[1:-1]
    if t == "ansi_c_string":
        return _text(node)[2:-1]
    if t == "string":
        parts: list[str] = []
        for c in node.named_children:
            if c.type != "string_content":
                return None
            parts.append(_text(c))
        return "".join(parts)
    if t == "concatenation":
        parts = []
        for c in node.named_children:
            v = _literal(c)
            if v is None:
                return None
            parts.append(v)
        return "".join(parts)
    return None


def _as_written(node: Node) -> str:
    """Argument text with one layer of outer quotes removed."""
    s = _text(node)
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        return s[1:-1]
    return s


def _base(name: str) -> str:
    return name.lstrip("\\").rsplit("/", 1)[-1].lower()


@dataclass
class _Cmd:
    node: Node
    name: str
    words: list[Node]
    wrapped_by: list[str] = field(default_factory=list)

    @property
    def line(self) -> int:
        return self.node.start_point[0] + 1

    def args(self) -> list[str | None]:
        return [_literal(w) for w in self.words]

    def flags(self) -> set[str]:
        out: set[str] = set()
        for a in self.args():
            if a and a.startswith("--"):
                out.add(a.lower())
            elif a and a.startswith("-") and len(a) > 1:
                out.add(a.lower())
                out.update(f"-{ch}" for ch in a[1:].lower())
        return out

    def positionals(self) -> list[Node]:
        return [w for w in self.words if not (_literal(w) or "").startswith("-")]


def _unwrap(node: Node) -> _Cmd | None:
    name_node = node.child_by_field_name("name")
    if name_node is None:
        return None
    words = [
        c
        for c in node.named_children
        if c.id != name_node.id
        and c.type not in ("variable_assignment", "comment")
        and not c.type.endswith("redirect")
    ]
    name = _base(_text(name_node))
    wrapped: list[str] = []
    while name in _WRAPPERS and not (
        name == "command" and any(_literal(w) in ("-v", "-V") for w in words)
    ):
        i = 0
        skipped_value = False
        while i < len(words):
            a = _literal(words[i]) or ""
            if a.startswith("-"):
                i += 2 if a in _WRAPPER_VALUE_OPTS else 1
                continue
            if name == "env" and "=" in a:
                i += 1
                continue
            if name == "nice" and not skipped_value and a.lstrip("-").isdigit():
                skipped_value = True
                i += 1
                continue
            break
        if i >= len(words):
            break
        wrapped.append(name)
        name, words = _base(_text(words[i])), words[i + 1 :]
    return _Cmd(node, name, words, wrapped)


MAX_NESTING = 4  # sh -c "sh -c '…'" levels summarized


class _Walker:
    def __init__(self, path: str, text: str, nesting: int = 0) -> None:
        self.nesting = nesting
        self.text = text
        self.lines = text.splitlines()
        self.s = CodeSummary(language="shell", path=path)
        self.taint: dict[str, set[Source]] = {}
        self._finding_keys: set[tuple[str, int]] = set()
        self._flow_keys: set[tuple[Source, Sink, int]] = set()
        self._hosts: list[tuple[int, str]] = []
        self._urls: list[tuple[int, str]] = []

    # --- recording ---------------------------------------------------------------------
    def _line_text(self, line: int) -> str:
        return self.lines[line - 1].strip()[:MAX_CALL_TEXT] if 0 < line <= len(self.lines) else ""

    def finding(self, rule: str, line: int) -> None:
        if (rule, line) not in self._finding_keys:
            self._finding_keys.add((rule, line))
            self.s.findings.append((rule, line, self._line_text(line)))

    def sink(self, sink: Sink, data: set[Source], line: int, via: str) -> None:
        self.s.sinks.add(sink)
        for src in sorted(data):
            if src is Source.NETWORK and sink is Sink.NETWORK:
                continue
            if (src, sink, line) not in self._flow_keys:
                self._flow_keys.add((src, sink, line))
                self.s.flows.append(Flow(source=src, sink=sink, line=line, via=f"{src} → {via}"))

    def source(self, *srcs: Source) -> set[Source]:
        self.s.sources.update(srcs)
        return set(srcs)

    # --- walking -----------------------------------------------------------------------
    def run(self, root: Node) -> None:
        self.block(root)
        self._collect_literals(root)
        self.s.urls = list(dict.fromkeys(u for _, u in sorted(self._urls)))
        self.s.hosts = list(dict.fromkeys(h for _, h in sorted(self._hosts)))

    def block(self, node: Node) -> set[Source]:
        """Run every statement under ``node``; returns what the last one prints."""
        out: set[Source] = set()
        for c in node.named_children:
            out = self.statement(c, set(), stdin_bound=False)
        return out

    def statement(self, node: Node, upstream: set[Source], stdin_bound: bool) -> set[Source]:
        t = node.type
        if t == "command":
            return self.command(node, upstream, stdin_bound, piped=bool(upstream))
        if t == "pipeline":
            return self.pipeline(node)
        if t == "redirected_statement":
            return self.redirected(node, upstream, stdin_bound)
        if t == "variable_assignment":
            self.assign(node)
            return set()
        if t in ("declaration_command", "unset_command"):
            for c in node.named_children:
                if c.type == "variable_assignment":
                    self.assign(c)
            return set()
        if t == "comment":
            return set()
        out: set[Source] = set()
        for c in node.named_children:
            out |= self.statement(c, upstream, stdin_bound)
        return out

    def pipeline(self, node: Node) -> set[Source]:
        upstream: set[Source] = set()
        fetched = False
        parts = [c for c in node.named_children if c.type != "comment"]
        for i, part in enumerate(parts):
            cmd_node = part if part.type == "command" else None
            if part.type == "redirected_statement":
                body = part.child_by_field_name("body")
                cmd_node = body if body is not None and body.type == "command" else None
            cmd = _unwrap(cmd_node) if cmd_node is not None else None
            if i > 0 and cmd is not None and fetched and self._runs_stdin(cmd):
                self.finding("CA6", cmd.line)
            out = self.statement(part, upstream, stdin_bound=i > 0)
            if cmd is not None and (cmd.name in _FETCH or self._decodes(cmd)):
                fetched = True
            upstream = out
        return upstream

    def redirected(self, node: Node, upstream: set[Source], stdin_bound: bool) -> set[Source]:
        body = node.child_by_field_name("body")
        redirects = [c for c in node.named_children if c.type.endswith("redirect")]
        data_in = set(upstream)
        bound = stdin_bound
        for r in redirects:
            if r.type in ("heredoc_redirect", "herestring_redirect"):
                bound = True
                data_in |= self.arg_sources(r)
            elif r.type == "file_redirect" and _text(r).lstrip("0123456789").startswith("<"):
                bound = True
                dest = r.child_by_field_name("destination")
                if dest is not None and (src := read_source(_as_written(dest))):
                    data_in |= self.source(src)
        out = self.statement(body, data_in, bound) if body is not None else set()
        cmd = _unwrap(body) if body is not None and body.type == "command" else None
        self.redirect_writes(redirects, out, cmd)
        return out

    def redirect_writes(self, redirects: list[Node], data: set[Source], cmd: _Cmd | None) -> None:
        for r in redirects:
            if r.type != "file_redirect":
                continue
            raw = _text(r)
            if "/dev/tcp/" in raw or "/dev/udp/" in raw:
                self.finding("CA7", r.start_point[0] + 1)
                self.sink(Sink.NETWORK, data, r.start_point[0] + 1, "/dev/tcp")
            op = raw.lstrip("0123456789")
            interactive = cmd is not None and cmd.name in _SHELLS and "-i" in cmd.flags()
            if interactive and op.startswith((">&", "&>")):
                self.finding("CA7", r.start_point[0] + 1)
            if not op.startswith(_WRITE_OPS) or op.startswith((">&", "&>&")):
                continue
            dest = r.child_by_field_name("destination")
            if dest is not None:
                self.write(dest, data, cmd.name if cmd else "redirect")

    def write(self, node: Node, data: set[Source], via: str) -> None:
        target = _as_written(node)
        literal = _literal(node) is not None
        if not literal and not target.startswith(("$HOME", "${HOME}", "~")):
            return
        if target.startswith("/dev/") or not target:
            return
        self.s.writes.append(target)
        line = node.start_point[0] + 1
        if target.startswith("/etc/sudoers"):
            self.finding("PV2", line)
        if (sink := write_sink(target)) is not None:
            self.sink(sink, data, line, via)

    def assign(self, node: Node) -> None:
        name_node = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if name_node is None:
            return
        srcs = self.arg_sources(value) if value is not None else set()
        self.taint[_text(name_node)] = srcs

    def arg_sources(self, node: Node) -> set[Source]:
        """Sources an argument carries: tainted or secret variables, substitutions, cred paths."""
        out: set[Source] = set()
        stack = [node]
        while stack:
            n = stack.pop()
            t = n.type
            if t in ("simple_expansion", "expansion"):
                out |= self.var(n)
                continue
            if t in _SUBST:
                out |= self.block(n)
                continue
            if t in ("word", "string_content", "raw_string", "heredoc_body", "heredoc_content"):
                src = read_source(_as_written(n))
                if src is Source.CREDENTIAL_FILE:
                    out |= self.source(src)
            stack.extend(reversed(n.named_children))
        return out

    def var(self, node: Node) -> set[Source]:
        name = next(
            (
                _text(c)
                for c in node.named_children
                if c.type in ("variable_name", "special_variable_name")
            ),
            "",
        )
        if name in self.taint:
            return set(self.taint[name])
        src = var_source(name)
        return self.source(src) if src else set()

    # --- one command -------------------------------------------------------------------
    def command(
        self, node: Node, upstream: set[Source], stdin_bound: bool, piped: bool
    ) -> set[Source]:
        for c in node.named_children:
            if c.type == "variable_assignment":
                self.assign(c)
        cmd = _unwrap(node)
        if cmd is None:
            return upstream
        line = cmd.line
        name = cmd.name
        args = cmd.args()
        self._record_call(cmd, args)
        if (
            "sudo" in cmd.wrapped_by
            or "doas" in cmd.wrapped_by
            or name in ("sudo", "doas", "visudo")
        ):
            self.finding("PV2", line)
        arg_src: set[Source] = set()
        for w in cmd.words:
            arg_src |= self.arg_sources(w)
        inner = [w for w in cmd.words if w.type in _SUBST or self._has_subst(w)]
        fetched_inside = any(self._contains_fetch(w) for w in inner)
        data = arg_src | upstream

        if name == "rm":
            self._rm(cmd)
        if name == "chmod" and any(a and _CHMOD_DANGER.match(a) for a in args):
            self.finding("PV2", line)
        if name in ("nc", "ncat", "netcat") and self._nc_exec(cmd):
            self.finding("CA7", line)
        if name == "socat" and any(a and re.search(r"(?i)\b(exec|system):", a) for a in args):
            self.finding("CA7", line)

        # file reads
        for p in cmd.positionals():
            lit = _literal(p)
            if lit is not None and name in _FILE_READERS | _NET and (src := read_source(lit)):
                data |= self.source(src)
                arg_src |= {src}

        if name in _NET:
            self.sink(Sink.NETWORK, data, line, name)
            self._net_hosts(cmd)
        if name in _EVALS:
            if name == "eval" and any(a is None for a in args):
                self.finding("CA1", line)
            if fetched_inside:
                self.finding("CA6", line)
            if name in ("eval", "iex", "invoke-expression") or inner:
                self.sink(Sink.EVAL, data, line, name)
        if name in _INTERP:
            self._interpreter(cmd, args, upstream, stdin_bound, piped, fetched_inside)

        # writes made by the command itself
        positionals = cmd.positionals()
        if name == "tee":
            for p in positionals:
                self.write(p, upstream, "tee")
        elif name in ("cp", "mv", "install", "ln", "rsync") and len(positionals) >= 2:
            self.write(positionals[-1], set(), name)
        elif name == "dd":
            for w in cmd.words:
                lit = _literal(w) or ""
                if lit.startswith("of="):
                    self._write_text(w, lit[3:], name)
        for c in node.named_children:
            if c.type == "file_redirect":
                self.redirect_writes([c], self._produces(cmd, upstream, arg_src, stdin_bound), cmd)
        if name == "read":
            for p in cmd.positionals():
                if (v := _literal(p)) is not None:
                    self.taint[v] = set(upstream) if stdin_bound else self.source(Source.STDIN)
        return self._produces(cmd, upstream, arg_src, stdin_bound)

    def _write_text(self, node: Node, target: str, via: str) -> None:
        if target and not target.startswith("/dev/"):
            self.s.writes.append(target)
            if (sink := write_sink(target)) is not None:
                self.sink(sink, set(), node.start_point[0] + 1, via)

    def _produces(
        self, cmd: _Cmd, upstream: set[Source], arg_src: set[Source], stdin_bound: bool
    ) -> set[Source]:
        name = cmd.name
        if name in _FETCH:
            return self.source(Source.NETWORK) | upstream
        if name in _ENV_DUMPERS and not cmd.positionals():
            return self.source(Source.ENV)
        if name in _STDIN_READERS:
            positional = cmd.positionals()
            reads_stdin = len(positional) <= (1 if name in ("jq", "sed", "awk", "grep") else 0)
            if reads_stdin and not stdin_bound and not upstream:
                return self.source(Source.STDIN) | arg_src
        return upstream | arg_src

    def _interpreter(
        self,
        cmd: _Cmd,
        args: list[str | None],
        upstream: set[Source],
        stdin_bound: bool,
        piped: bool,
        fetched_inside: bool,
    ) -> None:
        line, name = cmd.line, cmd.name
        for i, a in enumerate(args):
            if a is not None and a.lower() in _CODE_FLAGS and i + 1 < len(cmd.words):
                code = cmd.words[i + 1]
                srcs = self.arg_sources(code)
                inner_text = args[i + 1]
                if inner_text is not None and name in _SHELLS:
                    srcs |= self.nested(inner_text, line, code.start_byte)
                if args[i + 1] is None:
                    if name in _SHELLS:
                        self.finding("CA2", line)
                    if self._contains_fetch(code):
                        self.finding("CA6", line)
                self.sink(Sink.SHELL, srcs | upstream, line, f"{name} {a}")
                return
        if any(w.type == "process_substitution" for w in cmd.words):
            if fetched_inside:
                self.finding("CA6", line)
            data: set[Source] = set()
            for w in cmd.words:
                if w.type == "process_substitution":
                    data |= self.arg_sources(w)
            self.sink(Sink.SHELL, data, line, name)
            return
        if (piped or stdin_bound) and self._runs_stdin(cmd):
            self.sink(Sink.SHELL, upstream, line, name)

    def nested(self, text: str, line: int, pos: int) -> set[Source]:
        """Summarize a literal `sh -c` program and fold it into this one at ``line``."""
        if self.nesting >= MAX_NESTING:
            return set()
        tree = parse_shell(text)
        if tree is None:
            return set()
        inner = _Walker(self.s.path, text, self.nesting + 1)
        inner.run(tree.root_node)
        for rule, _, _ in inner.s.findings:
            self.finding(rule, line)
        for f in inner.s.flows:
            self.sink(f.sink, {f.source}, line, f.via.split(" → ", 1)[-1])
        self.s.sinks.update(inner.s.sinks)
        self.s.sources.update(inner.s.sources)
        self.s.writes.extend(inner.s.writes)
        self._urls.extend((pos, u) for u in inner.s.urls)
        self._hosts.extend((pos, h) for h in inner.s.hosts)
        return set()

    def _runs_stdin(self, cmd: _Cmd) -> bool:
        """An interpreter or eval reading its program from stdin."""
        if cmd.name in ("iex", "invoke-expression"):
            return True
        if cmd.name not in _INTERP:
            return False
        if any((a or "").lower() in _CODE_FLAGS for a in cmd.args()):
            return False
        positionals = [p for p in cmd.positionals() if _literal(p) != "-"]
        return not positionals or "-s" in cmd.flags()

    def _decodes(self, cmd: _Cmd) -> bool:
        return cmd.name in ("base64", "openssl", "xxd") and bool(
            {"-d", "--decode", "-r"}.intersection(cmd.flags())
        )

    def _has_subst(self, node: Node) -> bool:
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type in _SUBST:
                return True
            stack.extend(n.named_children)
        return False

    def _contains_fetch(self, node: Node) -> bool:
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type == "command" and (c := _unwrap(n)) and (c.name in _FETCH or self._decodes(c)):
                return True
            stack.extend(n.named_children)
        return False

    def _rm(self, cmd: _Cmd) -> None:
        f = cmd.flags()  # lower-cased, so -R counts as -r
        if not ({"-r", "--recursive"} & f and {"-f", "--force"} & f):
            return
        for p in cmd.positionals():
            if p.type in ("simple_expansion", "expansion") or _as_written(p) in _RM_DANGER:
                self.finding("CA8", cmd.line)
                return

    def _nc_exec(self, cmd: _Cmd) -> bool:
        for a in cmd.args():
            if not a:
                continue
            al = a.lower()
            if al in ("--exec", "--sh-exec", "--lua-exec"):
                return True
            if al.startswith("-") and not al.startswith("--") and ({"e", "c"} & set(al[1:])):
                return True
        return False

    def _net_hosts(self, cmd: _Cmd) -> None:
        name = cmd.name
        prev = ""
        for w in cmd.words:
            a = _literal(w)
            if a is None:
                prev = ""
                continue
            candidate: str | None = None
            if "://" in a:
                candidate = None  # urls are collected from literals
            elif name in ("ssh", "scp", "sftp", "rsync"):
                if not a.startswith("-") and prev not in ("-i", "-p", "-P", "-o", "-l", "-F", "-e"):
                    host = a.split("@", 1)[-1]
                    if ":" in host or name in ("ssh", "sftp"):
                        candidate = host.split(":", 1)[0]
            elif name in ("nc", "ncat", "netcat", "telnet", "socat"):
                if not a.startswith("-") and prev not in _NC_VALUE_OPTS:
                    candidate = a
            elif name in _FETCH and not a.startswith("-") and prev not in _CURL_VALUE_OPTS:
                candidate = a.split("/", 1)[0].split(":", 1)[0]
            if candidate and is_host(candidate) and ("." in candidate or candidate == "localhost"):
                self._hosts.append((w.start_byte, candidate.lower()))
            prev = a

    def _record_call(self, cmd: _Cmd, args: list[str | None]) -> None:
        if len(self.s.calls) >= MAX_CALLS:
            return
        shown = [a if a is not None else DYNAMIC for a in args]
        self.s.calls.append(
            Call(
                name=cmd.name,
                line=cmd.line,
                args=shown,
                dynamic=any(a is None for a in args),
                text=self._line_text(cmd.line),
            )
        )

    def _collect_literals(self, root: Node) -> None:
        for n in _iter(root):
            if n.type in ("word", "string_content", "raw_string", "heredoc_body", "ansi_c_string"):
                base = n.start_byte
                raw = n.text or b""
                for off, url in find_urls(raw.decode("utf-8", errors="replace")):
                    pos = base + len(raw.decode("utf-8", errors="replace")[:off].encode())
                    self._urls.append((pos, url))
                    if (h := host_of(url)) is not None:
                        self._hosts.append((pos, h))


def _iter(root: Node) -> Iterator[Node]:
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == "comment":
            continue
        yield n
        stack.extend(reversed(n.children))


def summarize_shell(path: str, text: str) -> CodeSummary:
    tree = parse_shell(text)
    if tree is None:
        return CodeSummary(language="shell", path=path, parsed=False, parse_issue="parse_failed")
    w = _Walker(path, text)
    try:
        w.run(tree.root_node)
    except RecursionError:
        return CodeSummary(language="shell", path=path, parsed=False, parse_issue="parse_failed")
    return w.s


_INPUT_VARS = {"TOOL_INPUT", "CLAUDE_TOOL_INPUT", "ARGUMENTS"}
_OUTPUT_ONLY = {"echo", "printf", "test", "[", "true", ":"}


def unquoted_input_lines(text: str) -> list[int]:
    """Lines where tool input reaches a command as an unquoted word (split and globbed).

    Tool input is ``$TOOL_INPUT``, ``$CLAUDE_TOOL_INPUT``, ``$ARGUMENTS``, or a variable
    assigned from a ``jq`` substitution or from one of those. Output-only commands are skipped.
    """
    tree = parse_shell(text)
    if tree is None:
        return []
    nodes = list(_iter(tree.root_node))
    tainted = set(_INPUT_VARS)
    for n in sorted(nodes, key=lambda n: n.start_byte):
        if n.type != "variable_assignment":
            continue
        name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
        if name is None or value is None:
            continue
        uses_input = any(
            (c.type == "command" and (cmd := _unwrap(c)) is not None and cmd.name == "jq")
            or (
                c.type in ("simple_expansion", "expansion")
                and any(_text(v) in tainted for v in c.named_children)
            )
            for c in _iter(value)
        )
        if uses_input:
            tainted.add(_text(name))
    lines: list[int] = []
    for n in nodes:
        if n.type != "command":
            continue
        cmd = _unwrap(n)
        if cmd is None or cmd.name in _OUTPUT_ONLY:
            continue
        for w in cmd.words:
            parts = w.named_children if w.type == "concatenation" else [w]
            for p in parts:
                if p.type in ("simple_expansion", "expansion") and any(
                    _text(v) in tainted for v in p.named_children
                ):
                    lines.append(n.start_point[0] + 1)
    return sorted(set(lines))
