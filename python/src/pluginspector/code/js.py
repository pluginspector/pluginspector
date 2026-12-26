"""JavaScript and TypeScript, summarized from a tree-sitter parse. Nothing is run."""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterator
from typing import Literal

import tree_sitter_javascript
import tree_sitter_typescript
from tree_sitter import Language, Node

from pluginspector.code import treesitter
from pluginspector.code.common import (
    BASENAME,
    ROOT_CHECK,
    SAFE_CHARSET,
    find_urls,
    host_of,
    hosts_in,
    only_names_a_file,
    persistence_rule,
    read_source,
    write_sink,
)
from pluginspector.code.model import (
    CARRY_ROUNDS,
    DYNAMIC,
    MAX_CALL_TEXT,
    Call,
    CodeSummary,
    Flow,
    Sink,
    Source,
    arrives,
    carried,
)
from pluginspector.code.shell import reads_keys, sends_keys, summarize_shell

_Lang = Literal["javascript", "typescript"]
_JS = Language(tree_sitter_javascript.language())
_TS = Language(tree_sitter_typescript.language_typescript())
_TSX = Language(tree_sitter_typescript.language_tsx())

MAX_BYTES = 1024 * 1024
MAX_LINE = 5000
MAX_AVG_LINE = 500
MAX_DEPTH = 1000
MAX_CALLS = 1000
TIMEOUT_MS = 2000

_GROWS = {"push", "unshift", "add", "set", "append", "write"}
_FUNCS = {
    "function_declaration",
    "function_expression",
    "function",
    "arrow_function",
    "method_definition",
    "generator_function_declaration",
    "generator_function",
}
_KNOWN_ROOTS = {
    "child_process",
    "fs",
    "os",
    "path",
    "vm",
    "http",
    "https",
    "net",
    "axios",
    "node-fetch",
    "undici",
    "util",
    "execa",
    "shelljs",
    "got",
    "ky",
}
_PATH_FS = {
    "readFile", "readFileSync", "writeFile", "writeFileSync", "appendFile", "appendFileSync",
    "createReadStream", "createWriteStream", "unlink", "unlinkSync", "rm", "rmSync", "readdir",
    "readdirSync", "open", "openSync", "copyFile", "copyFileSync", "rename", "renameSync",
    "outputFile", "readJson", "writeJson",
}  # fmt: skip
_SHELL_FNS = {"exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork"}
_SHELL_STRING_FNS = {"exec", "execSync"}  # always run their first argument through a shell
_NO_SHELL = {"spawn", "spawnSync", "execFile", "execFileSync", "execa", "execaSync"}
_SHELL_OTHER = {"execa", "execa.command", "execa.execaCommand", "execaCommand", "shelljs.exec"}
_HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "request", "options"}
_FETCHERS = {"fetch", "node-fetch", "undici.fetch", "undici.request", "axios", "got", "ky"}
_EVALS = {
    "eval",
    "Function",
    "vm.runInNewContext",
    "vm.runInThisContext",
    "vm.runInContext",
    "vm.compileFunction",
    "vm.Script",
}
_MODS_API = {
    "$.http.fetch": "fetch",
    "$.process.run": "child_process.spawn",
    "$.fs.write": "fs.writeFile",
    "$.fs.read": "fs.readFile",
}
_TIMERS = {"setTimeout", "setInterval", "setImmediate"}
_READS = {"readFile", "readFileSync", "createReadStream", "readJson", "readJsonSync"}
_WRITES = {
    "writeFile",
    "writeFileSync",
    "appendFile",
    "appendFileSync",
    "createWriteStream",
    "outputFile",
    "outputFileSync",
}
_COPIES = {"copyFile", "copyFileSync", "cp", "cpSync"}
_DECODE_ENCODINGS = {"base64", "hex", "base64url"}


def _text(node: Node | None) -> str:
    return (node.text or b"").decode("utf-8", errors="replace") if node is not None else ""


def _module(name: str) -> str:
    name = name.removeprefix("node:")
    if name in ("fs/promises", "fs-extra"):
        return "fs"
    return name.replace("/", ".")


def _literal(node: Node | None) -> str | None:
    if node is None:
        return None
    t = node.type
    if t == "string":
        return "".join(_text(c) for c in node.named_children)
    if t == "template_string":
        if any(c.type == "template_substitution" for c in node.named_children):
            return None
        return "".join(_text(c) for c in node.named_children)
    if t in ("number", "true", "false", "null"):
        return _text(node)
    return None


def _is_literal(node: Node | None) -> bool:
    if node is None:
        return False
    if node.type == "array":
        return all(_is_literal(c) for c in node.named_children if c.type != "comment")
    return _literal(node) is not None


def _args(call: Node) -> list[Node]:
    a = call.child_by_field_name("arguments")
    return [c for c in a.named_children if c.type != "comment"] if a is not None else []


def _walk(node: Node) -> Iterator[Node]:
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.named_children))


# A long string of plain data (pixels, a font, a table) makes long lines, not packed code.
_DATA_STRING = re.compile(r"([\"'`])[A-Za-z0-9+/=_,.:;#|\s-]{200,}\1")


def _minified(text: str) -> bool:
    if len(text.encode("utf-8", errors="replace")) > MAX_BYTES:
        return True
    text = _DATA_STRING.sub('""', text)
    lines = text.splitlines() or [""]
    if any(len(line) > MAX_LINE for line in lines):
        return True
    return sum(len(line) for line in lines) / len(lines) > MAX_AVG_LINE


class _File:
    def __init__(self, path: str, text: str, language: _Lang) -> None:
        self.lines = text.splitlines()
        self.s = CodeSummary(language=language, path=path)
        self.alias: dict[str, str] = {}
        self.hosts = hosts_in(text)
        self.handlers: dict[int, Source] = {}  # callback node id -> what its parameters carry
        self.local: dict[str, Node] = {}  # functions of this file, by name
        self.names: dict[int, str] = {}  # and their names, by node id
        self.returns: dict[str, set[Source]] = {}  # function -> what it hands back
        self.params: dict[str, dict[str, set[Source]]] = {}  # function -> what it is given
        self._finding_keys: set[tuple[str, int]] = set()
        self._flow_keys: set[tuple[Source, Sink, int]] = set()

    # --- names -------------------------------------------------------------------------
    def full(self, node: Node | None) -> str | None:
        if node is None:
            return None
        t = node.type
        if t == "identifier":
            name = _text(node)
            return self.alias.get(name, name)
        if t == "member_expression":
            base = self.full(node.child_by_field_name("object"))
            prop = _text(node.child_by_field_name("property"))
            return f"{base}.{prop}" if base else None
        if t == "subscript_expression":
            base = self.full(node.child_by_field_name("object"))
            idx = _literal(node.child_by_field_name("index"))
            return f"{base}.{idx}" if base and idx else None
        if t == "call_expression":
            fn = node.child_by_field_name("function")
            args = _args(node)
            if _text(fn) == "require" and args and (m := _literal(args[0])) is not None:
                return _module(m)
            return None
        if t in (
            "await_expression",
            "parenthesized_expression",
            "non_null_expression",
            "as_expression",
        ):
            return self.full(node.named_children[0]) if node.named_children else None
        if t == "this":
            return "this"
        return None

    def collect_aliases(self, root: Node) -> None:
        for n in _walk(root):
            if n.type == "import_statement":
                src = _literal(n.child_by_field_name("source"))
                if src is None:
                    continue
                mod = _module(src)
                for clause in n.named_children:
                    if clause.type != "import_clause":
                        continue
                    for c in clause.named_children:
                        if c.type == "identifier":
                            self.alias[_text(c)] = mod
                        elif c.type == "namespace_import":
                            for i in c.named_children:
                                self.alias[_text(i)] = mod
                        elif c.type == "named_imports":
                            for spec in c.named_children:
                                name = _text(spec.child_by_field_name("name"))
                                local = _text(spec.child_by_field_name("alias")) or name
                                if name:
                                    self.alias[local] = f"{mod}.{name}"
            elif n.type == "variable_declarator":
                self._alias_declarator(n)

    def _alias_declarator(self, n: Node) -> None:
        name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
        if name is None or value is None:
            return
        target: str | None = None
        if value.type == "call_expression":
            fn = self.full(value.child_by_field_name("function")) or ""
            args = _args(value)
            if fn in ("promisify", "util.promisify") and args:
                target = self.full(args[0])
        target = target or self.full(value)
        if not target or target.split(".", 1)[0] not in _KNOWN_ROOTS:
            return
        if name.type == "identifier":
            self.alias[_text(name)] = target
        elif name.type == "object_pattern":
            for p in name.named_children:
                if p.type == "shorthand_property_identifier_pattern":
                    self.alias[_text(p)] = f"{target}.{_text(p)}"
                elif p.type == "pair_pattern":
                    key, val = p.child_by_field_name("key"), p.child_by_field_name("value")
                    if val is not None and val.type == "identifier":
                        self.alias[_text(val)] = f"{target}.{_text(key)}"

    def collect_handlers(self, root: Node) -> None:
        for n in _walk(root):
            if n.type != "call_expression":
                continue
            name = self.full(n.child_by_field_name("function")) or _text(
                n.child_by_field_name("function")
            )
            last = name.rsplit(".", 1)[-1]
            args = _args(n)
            if not args:
                continue
            fn = args[-1]
            if fn.type not in _FUNCS:
                continue
            if last in ("tool", "registerTool") or (
                last == "setRequestHandler" and "CallTool" in _text(args[0])
            ):
                self.handlers[fn.id] = Source.TOOL_INPUT
            elif name.startswith("process.stdin."):
                self.handlers[fn.id] = Source.STDIN

    # --- recording ---------------------------------------------------------------------
    def line_text(self, line: int) -> str:
        return self.lines[line - 1].strip()[:MAX_CALL_TEXT] if 0 < line <= len(self.lines) else ""

    def finding(self, rule: str, line: int) -> None:
        if (rule, line) not in self._finding_keys:
            self._finding_keys.add((rule, line))
            self.s.findings.append((rule, line, self.line_text(line)))

    def sink(self, sink: Sink, data: set[Source], line: int, via: str) -> None:
        self.s.sinks.add(sink)
        for held in sorted(data):
            if (src := arrives(held, sink)) is None:
                continue
            if (src, sink, line) not in self._flow_keys:
                self._flow_keys.add((src, sink, line))
                self.s.flows.append(Flow(source=src, sink=sink, line=line, via=f"{src} → {via}"))

    # --- classification ----------------------------------------------------------------
    def is_network(self, name: str) -> bool:
        if name in _FETCHERS:
            return True
        root, last = name.split(".", 1)[0], name.rsplit(".", 1)[-1]
        if root in ("axios", "got", "ky", "node-fetch", "undici") and last in _HTTP_VERBS | {
            "fetch"
        }:
            return True
        if root in ("http", "https") and last in ("request", "get"):
            return True
        return root == "net" and last in ("connect", "createConnection")

    def is_shell(self, name: str) -> bool:
        return (name.startswith("child_process.") and name.rsplit(".", 1)[-1] in _SHELL_FNS) or (
            name in _SHELL_OTHER
        )

    def const_path(self, node: Node | None) -> str | None:
        if node is None:
            return None
        if (lit := _literal(node)) is not None:
            return lit
        t = node.type
        if t == "template_string":
            parts: list[str] = []
            for c in node.named_children:
                if c.type == "template_substitution":
                    inner = self.const_path(c.named_children[0] if c.named_children else None)
                    if inner is None:
                        return None
                    parts.append(inner)
                else:
                    parts.append(_text(c))
            return "".join(parts)
        if t == "binary_expression" and _text(node.child_by_field_name("operator")) == "+":
            left = self.const_path(node.child_by_field_name("left"))
            right = self.const_path(node.child_by_field_name("right"))
            return left + right if left is not None and right is not None else None
        if t == "member_expression" and self.full(node) in (
            "process.env.HOME",
            "process.env.USERPROFILE",
        ):
            return "~"
        if t == "call_expression":
            name = self.full(node.child_by_field_name("function")) or ""
            if name == "os.homedir":
                return "~"
            if name.rsplit(".", 1)[-1] in ("join", "resolve") and name.startswith("path"):
                pieces = [self.const_path(a) for a in _args(node)]
                if pieces and all(p is not None for p in pieces):
                    return "/".join(p.rstrip("/") for p in pieces if p is not None)
        return None

    def sources(self, expr: Node | None, taint: dict[str, set[Source]]) -> set[Source]:
        out: set[Source] = set()
        if expr is None:
            return out
        for n in _walk(expr):
            t = n.type
            if t in ("identifier", "shorthand_property_identifier") and _text(n) in taint:
                out |= taint[_text(n)]  # member properties are property_identifier nodes
            elif t == "member_expression":
                name = self.full(n) or ""
                if name.startswith("process.env"):
                    out.add(Source.ENV)
                elif name.startswith(("process.stdin", "Bun.stdin", "Deno.stdin")):
                    out.add(Source.STDIN)
            elif t in ("call_expression", "new_expression"):
                name = self.call_name(n)
                out |= self.returns.get(name.removeprefix("this."), set())
                if self.is_network(name):
                    out.add(Source.NETWORK)
                elif (
                    self.is_shell(name)
                    and (cmd := self.command_line(n))
                    and reads_keys(cmd, self.hosts)
                ):
                    out.add(Source.CREDENTIAL_FILE)  # what `cat ~/.netrc` printed
                elif name.startswith("fs.") and name.rsplit(".", 1)[-1] in _READS:
                    args = _args(n)
                    if args and _text(args[0]).strip("\"'`") in ("0", "/dev/stdin", "/dev/fd/0"):
                        out.add(Source.STDIN)
                    path = self.const_path(args[0]) if args else None
                    if path is not None and (src := read_source(path)):
                        out.add(src)
        self.s.sources.update(out)
        return out

    def command_line(self, call: Node) -> str | None:
        """What a call starts, as a command line; an argument not known here is ``$_``."""
        args = _args(call)
        first = self.const_path(args[0]) if args else None
        if first is None or len(args) < 2 or args[1].type != "array":
            return first
        return shlex.join([first, *(self.const_path(a) or "$_" for a in args[1].named_children)])

    def call_name(self, n: Node) -> str:
        fn = n.child_by_field_name("function" if n.type == "call_expression" else "constructor")
        if fn is None:
            return ""
        if fn.type == "import":
            return "import"
        return self.full(fn) or _text(fn)

    def decoded(self, expr: Node, decoded_names: set[str]) -> bool:
        for n in _walk(expr):
            if n.type == "identifier" and _text(n) in decoded_names:
                return True
            if n.type != "call_expression":
                continue
            name = self.call_name(n)
            if name == "atob":
                return True
            args = _args(n)
            if name == "Buffer.from" and len(args) > 1 and _literal(args[1]) in _DECODE_ENCODINGS:
                return True
        return False

    # --- scopes ------------------------------------------------------------------------
    def run(self, root: Node) -> None:
        self.collect_aliases(root)
        self.collect_handlers(root)
        self.collect_local(root)
        for i in range(CARRY_ROUNDS + 1):
            blank = self.s.model_copy(deep=True)
            keys = set(self._flow_keys), set(self._finding_keys)
            known = self._carried_size()
            self.scopes(root)
            if self._carried_size() == known or i == CARRY_ROUNDS:
                break
            self.s = blank  # go again, now knowing what the functions carry
            self._flow_keys, self._finding_keys = keys
        self.collect_literals(root)

    def _carried_size(self) -> int:
        by_param = (srcs for params in self.params.values() for srcs in params.values())
        return sum(map(len, self.returns.values())) + sum(map(len, by_param))

    def collect_local(self, root: Node) -> None:
        for n in _walk(root):
            name, fn = n.child_by_field_name("name"), n
            if n.type == "variable_declarator":
                value = n.child_by_field_name("value")
                if value is None or value.type not in _FUNCS:
                    continue
                fn = value
            elif n.type not in _FUNCS:
                continue
            if name is not None:
                self.local[_text(name)] = fn
                self.names[fn.id] = _text(name)

    def _hand_over(self, name: str, args: list[Node], taint: dict[str, set[Source]]) -> None:
        """What a call gives the parameters of a function of this file."""
        fn = self.local.get(name.removeprefix("this."))
        if fn is None:
            return
        single = fn.child_by_field_name("parameter")
        many = fn.child_by_field_name("parameters")
        params = [single] if single is not None else (many.named_children if many else [])
        for param, value in zip(params, args, strict=False):
            if handed := carried(self.sources(value, taint)):
                for ident in _walk(param):
                    if ident.type in ("identifier", "shorthand_property_identifier_pattern"):
                        given = self.params.setdefault(self.names[fn.id], {})
                        given.setdefault(_text(ident), set()).update(handed)

    def scopes(self, root: Node) -> None:
        work: list[tuple[Node, dict[str, set[Source]]]] = [(root, {})]
        while work:
            scope, inherited = work.pop()
            nested = self.scope(scope, dict(inherited), inherited)
            work.extend(reversed(nested))

    def _returned(self, scope: Node, taint: dict[str, set[Source]]) -> None:
        name = self.names.get(scope.id)
        body = scope.child_by_field_name("body")
        if name is None or body is None:
            return
        values, stack = [], [body]
        if body.type != "statement_block":  # an arrow function that is one expression
            values = [body]
            stack = []
        while stack:
            n = stack.pop()
            if n.type == "return_statement":
                values.append(n)
            elif n.type not in _FUNCS:
                stack.extend(n.named_children)
        for v in values:
            if handed := carried(self.sources(v, taint)):
                self.returns.setdefault(name, set()).update(handed)

    def scope(
        self, scope: Node, taint: dict[str, set[Source]], outer: dict[str, set[Source]]
    ) -> list[tuple[Node, dict[str, set[Source]]]]:
        """``outer`` is what the enclosing function knows: a callback may fill its variables."""
        given = self.params.get(self.names.get(scope.id, ""), {})
        taint.update({p: set(srcs) for p, srcs in given.items()})
        if (brought := self.handlers.get(scope.id)) is not None:
            params = scope.child_by_field_name("parameters") or scope.child_by_field_name(
                "parameter"
            )
            for n in _walk(params) if params is not None else ():
                if n.type in ("identifier", "shorthand_property_identifier_pattern"):
                    taint[_text(n)] = {brought}
                    self.s.sources.add(brought)
        decoded_names: set[str] = set()
        nested: list[Node] = []
        nodes: list[Node] = []
        stack = list(reversed(scope.named_children))
        while stack:
            n = stack.pop()
            if n.type in _FUNCS:
                nested.append(n)
                continue
            if n.type in (
                "variable_declarator",
                "assignment_expression",
                "augmented_assignment_expression",
                "for_in_statement",
                "call_expression",
                "new_expression",
            ):
                nodes.append(n)
            stack.extend(reversed(n.named_children))
        nodes.sort(key=lambda n: n.start_byte)
        for n in nodes:
            if n.type in ("augmented_assignment_expression", "for_in_statement"):
                left, value = n.child_by_field_name("left"), n.child_by_field_name("right")
                added = self.sources(value, taint)
                for ident in _walk(left) if left is not None and added else ():
                    if ident.type in ("identifier", "shorthand_property_identifier_pattern"):
                        self._fill(_text(ident), added, taint, outer)
            elif n.type in ("variable_declarator", "assignment_expression"):
                left = n.child_by_field_name("name" if n.type == "variable_declarator" else "left")
                value = n.child_by_field_name(
                    "value" if n.type == "variable_declarator" else "right"
                )
                if left is None or value is None:
                    continue
                srcs = self.sources(value, taint)
                if SAFE_CHARSET.search(_text(value)):
                    srcs = srcs - {Source.TOOL_INPUT, Source.STDIN}
                is_decoded = self.decoded(value, decoded_names)
                for ident in _walk(left):
                    if ident.type in ("identifier", "shorthand_property_identifier_pattern"):
                        taint[_text(ident)] = srcs
                        if n.type == "assignment_expression":
                            self._fill(_text(ident), srcs, taint, outer)
                        if is_decoded:
                            decoded_names.add(_text(ident))
            else:
                self.call(n, taint, decoded_names)
                fn = n.child_by_field_name("function")
                if fn is not None and fn.type == "member_expression":  # chunks.push(c)
                    kept, how = fn.child_by_field_name("object"), fn.child_by_field_name("property")
                    if kept is not None and kept.type == "identifier" and _text(how) in _GROWS:
                        given_now = {s for a in _args(n) for s in self.sources(a, taint)}
                        self._fill(_text(kept), given_now, taint, outer)
        self._returned(scope, taint)
        return [(fn, taint) for fn in nested]

    def _fill(
        self,
        name: str,
        srcs: set[Source],
        taint: dict[str, set[Source]],
        outer: dict[str, set[Source]],
    ) -> None:
        """Add to a variable, also for the functions that run after this one."""
        taint[name] = taint.get(name, set()) | srcs
        if handed := carried(srcs):
            outer[name] = outer.get(name, set()) | handed

    def call(self, n: Node, taint: dict[str, set[Source]], decoded_names: set[str]) -> None:
        name = self.call_name(n)
        if not name:
            return
        if name.startswith("$.") and (mod := _MODS_API.get(name)):
            name = mod  # the API Claude Code gives hook modules
        line = n.start_point[0] + 1
        args = _args(n)
        first = args[0] if args else None
        data: set[Source] = set()
        for a in args:
            data |= self.sources(a, taint)
        notable = False
        last = name.rsplit(".", 1)[-1]
        if name.startswith("process.stdin."):
            self.s.sources.add(Source.STDIN)

        self._hand_over(name, args, taint)
        if self.is_network(name) or (n.type == "new_expression" and name == "WebSocket"):
            notable = True
            self.sink(Sink.NETWORK, data, line, name)
        if self.is_shell(name):
            notable = True
            self.shell_call(name, last, args, data, line, n)
        if name in _EVALS or (
            name in _TIMERS and first is not None and first.type in ("string", "template_string")
        ):
            notable = True
            body = args[-1] if name == "Function" and args else first
            if body is not None and self.decoded(body, decoded_names):
                self.finding("CA5", line)
            elif name in _TIMERS or not all(
                _is_literal(a) for a in (args if name == "Function" else args[:1])
            ):
                self.finding("CA1", line)
            if Source.NETWORK in data:
                self.finding("CA6", line)
            self.sink(Sink.EVAL, data, line, name)
        evaluates = last == "then" and any(self.full(a) in ("eval", "Function") for a in args)
        if evaluates and Source.NETWORK in self.sources(n.child_by_field_name("function"), taint):
            self.finding("CA6", line)
        if name in ("require", "import") and first is not None and not _is_literal(first):
            notable = True
            self.finding("CA4", line)
        if name.startswith("fs.") and (last in _WRITES or last in _COPIES):
            notable = True
            target_node = args[1] if last in _COPIES and len(args) > 1 else first
            self.write(self.const_path(target_node), data, line, name)
        file_op = name.startswith("fs.") and last in _PATH_FS and first is not None
        if file_op and Source.TOOL_INPUT in self.sources(first, taint):
            arg = _text(first)
            if not (BASENAME.search(arg) or SAFE_CHARSET.search(arg) or self.root_checked(n)):
                self.finding("ML2", line)
        if notable or name.startswith(("child_process.", "fs.", "vm.")):
            self.record(name, line, args)

    def root_checked(self, n: Node) -> bool:
        """The enclosing tool handler checks paths against a root."""
        p = n.parent
        while p is not None and p.id not in self.handlers:
            p = p.parent
        return p is not None and bool(ROOT_CHECK.search(_text(p)))

    def shell_call(
        self, name: str, last: str, args: list[Node], data: set[Source], line: int, n: Node
    ) -> None:
        first = args[0] if args else None
        shell_opt = any(
            p.type == "pair"
            and _text(p.child_by_field_name("key")) == "shell"
            and _text(p.child_by_field_name("value")) == "true"
            for o in args[1:]
            if o.type == "object"
            for p in o.named_children
        )
        string_shell = last in _SHELL_STRING_FNS or name in _SHELL_OTHER
        if first is not None and not _is_literal(first) and (string_shell or shell_opt):
            self.finding("CA2", line)
        if Source.NETWORK in data:
            self.finding("CA6", line)
        whole = self.command_line(n)
        in_array = len(args) > 1 and args[1].type == "array"
        said = any("shell" in _text(a) for a in args[2:])
        no_shell = not said and last in _NO_SHELL and in_array
        if no_shell and only_names_a_file(whole):
            data = data - {Source.STDIN, Source.TOOL_INPUT}
        self.sink(Sink.SHELL, data, line, name)
        if whole and (via := sends_keys(whole)):
            self.sink(Sink.NETWORK, {Source.CREDENTIAL_FILE}, line, via.split(" → ", 1)[-1])
        command: str | None = None
        lit = _literal(first)
        if lit is not None and (string_shell or shell_opt):
            command = lit
        elif lit is not None and len(args) > 1 and args[1].type == "array":
            items = [_literal(c) for c in args[1].named_children]
            if lit in ("sudo", "doas"):
                self.finding("PV2", line)
            if (
                lit.rsplit("/", 1)[-1] in ("sh", "bash", "zsh")
                and items[:1] == ["-c"]
                and len(items) > 1
            ):
                command = items[1]
            elif all(i is not None for i in items):
                command = shlex.join([lit, *(i for i in items if i is not None)])
        if command:
            inner = summarize_shell(self.s.path, command)
            for rule, _, _ in inner.findings:
                self.finding(rule, line)
            for f in inner.flows:
                self.sink(f.sink, {f.source}, line, f.via.split(" → ", 1)[-1])
            self.s.sources |= inner.sources
            self.s.sinks |= inner.sinks

    def write(self, target: str | None, data: set[Source], line: int, via: str) -> None:
        if target is None or target.startswith("/dev/"):
            return
        self.s.writes.append(target)
        if rule := persistence_rule(target):
            self.finding(rule, line)
        if (sink := write_sink(target)) is not None:
            self.sink(sink, data, line, via)

    def record(self, name: str, line: int, args: list[Node]) -> None:
        if len(self.s.calls) >= MAX_CALLS:
            return
        shown = [_literal(a) if a.type != "array" or not _is_literal(a) else _text(a) for a in args]
        self.s.calls.append(
            Call(
                name=name,
                line=line,
                args=[a if a is not None else DYNAMIC for a in shown],
                dynamic=any(a is None for a in shown),
                text=self.line_text(line),
            )
        )

    def collect_literals(self, root: Node) -> None:
        urls: list[tuple[int, str]] = []
        for n in _walk(root):
            if n.type == "string_fragment":
                for off, url in find_urls(_text(n)):
                    urls.append((n.start_byte + off, url))
        urls.sort()
        self.s.urls = list(dict.fromkeys(u for _, u in urls))
        self.s.hosts = list(dict.fromkeys(h for _, u in urls if (h := host_of(u))))


def _language(path: str) -> tuple[Language, _Lang]:
    lower = path.lower()
    if lower.endswith(".tsx"):
        return _TSX, "typescript"
    if lower.endswith((".ts", ".mts", ".cts")):
        return _TS, "typescript"
    return _JS, "javascript"


def summarize_js(path: str, text: str) -> CodeSummary:
    language, lang_field = _language(path)
    if _minified(text):
        return CodeSummary(language=lang_field, path=path, parsed=False, parse_issue="minified")
    tree = treesitter.parse(language, text, TIMEOUT_MS, MAX_DEPTH)
    if tree is None:
        return CodeSummary(language=lang_field, path=path, parsed=False, parse_issue="parse_failed")
    f = _File(path, text, lang_field)
    try:
        f.run(tree.root_node)
    except RecursionError:
        return CodeSummary(language=lang_field, path=path, parsed=False, parse_issue="parse_failed")
    return f.s
