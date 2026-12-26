"""Python files, summarized from the stdlib `ast`. Nothing is imported or run."""

from __future__ import annotations

import ast
import shlex
from collections.abc import Iterator

from pluginspector.code.common import (
    BASENAME,
    ROOT_CHECK,
    SAFE_CHARSET,
    find_urls,
    host_of,
    hosts_in,
    is_host,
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

MAX_CALLS = 1000
_HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}
_HTTP_MODULES = ("requests", "httpx", "aiohttp", "urllib3")
_HTTP_EXACT = {"urllib.request.urlopen", "urllib.request.urlretrieve", "http.client.HTTPConnection"}
_CONNECTIONS = {
    "socket.socket", "socket.create_connection", "ssl.wrap_socket", "http.client.HTTPConnection",
    "http.client.HTTPSConnection", "smtplib.SMTP", "smtplib.SMTP_SSL", "ftplib.FTP",
    "ftplib.FTP_TLS", "paramiko.SSHClient", "websocket.create_connection",
}  # fmt: skip
_SENDS = {
    "send",
    "sendall",
    "sendto",
    "request",
    "sendmail",
    "send_message",
    "storbinary",
    "putrequest",
}
_SHELL_CALLS = {
    "os.system",
    "os.popen",
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.Popen",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "asyncio.create_subprocess_shell",
    "asyncio.create_subprocess_exec",
    "pty.spawn",
}
_ALWAYS_SHELL = {
    "os.system",
    "os.popen",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "asyncio.create_subprocess_shell",
}
_EVAL = {"eval", "exec", "compile"}
_DECODERS = {
    "base64.b64decode",
    "base64.b32decode",
    "base64.b85decode",
    "base64.a85decode",
    "base64.decodebytes",
    "base64.urlsafe_b64decode",
    "codecs.decode",
    "zlib.decompress",
    "gzip.decompress",
    "bz2.decompress",
    "lzma.decompress",
    "bytes.fromhex",
    "binascii.unhexlify",
    "binascii.a2b_base64",
    "marshal.loads",
}
_ENV_CALLS = {"os.getenv", "os.environ.get", "os.environ.copy", "os.environ.items"}
_STDIN_CALLS = {
    "input", "sys.stdin.read", "sys.stdin.readline", "sys.stdin.readlines",
    "fileinput.input", "fileinput.FileInput",
}  # fmt: skip
_NAMED_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_READ_METHODS = {"read_text", "read_bytes", "open"}
_WRITE_METHODS = {"write_text", "write_bytes"}
_SETUID = {"os.setuid", "os.seteuid", "os.setgid", "os.setegid", "os.setreuid", "os.setresuid"}
_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_PATH_FNS = {
    "open", "io.open", "builtins.open", "os.remove", "os.unlink", "os.listdir", "os.scandir",
    "os.rename", "os.replace", "os.rmdir", "os.makedirs", "os.walk", "shutil.rmtree",
    "shutil.copy", "shutil.copyfile", "shutil.copy2", "shutil.move",
}  # fmt: skip
_PATH_METHODS = {
    "read_text", "read_bytes", "write_text", "write_bytes", "open", "unlink", "iterdir",
    "rmdir", "mkdir", "touch", "glob", "rglob",
}  # fmt: skip


def _children_in_scope(node: ast.AST) -> Iterator[ast.AST]:
    """Every node under ``node`` that is not inside a nested function or class."""
    stack = list(ast.iter_child_nodes(node))
    while stack:
        n = stack.pop()
        yield n
        if not isinstance(n, (*_FUNC, ast.ClassDef)):
            stack.extend(ast.iter_child_nodes(n))


def _scopes(tree: ast.Module) -> Iterator[ast.AST]:
    yield tree
    for n in ast.walk(tree):
        if isinstance(n, _FUNC):
            yield n


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _is_false(n: ast.AST) -> bool:
    return isinstance(n, ast.Constant) and n.value is False


def _is_constant(node: ast.AST | None) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(_is_constant(e) for e in node.elts)
    return False


def _shown(node: ast.AST) -> str | None:
    if _is_constant(node):
        try:
            return repr(ast.literal_eval(node))
        except ValueError:
            return None
    return None


class _Module:
    def __init__(self, path: str, text: str, tree: ast.Module) -> None:
        self.text = text
        self.lines = text.splitlines()
        self.tree = tree
        self._tool_unchecked = False  # in a tool handler with no root check on paths
        self.s = CodeSummary(language="python", path=path)
        self.alias: dict[str, str] = {}
        self.hosts = hosts_in(text)
        self._finding_keys: set[tuple[str, int]] = set()
        self._flow_keys: set[tuple[Source, Sink, int]] = set()
        self._dup2_line: int | None = None
        self._hosts: list[tuple[int, int, str]] = []
        self._sockets: set[str] = set()
        self._modules: set[str] = set()
        self.attributes: dict[str, set[Source]] = {}  # what `self.x` was set to
        self.constants: dict[str, str] = {}  # names bound once, to text known here
        self.local: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.returns: dict[str, set[Source]] = {}  # function -> what it hands back
        self.params: dict[str, dict[str, set[Source]]] = {}  # function -> what it is given

    # --- names -------------------------------------------------------------------------
    def collect_sockets(self) -> None:
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call):
                fn = self.full(n.value.func) or ""
                if fn in _CONNECTIONS or fn.endswith(".accept"):
                    for t in n.targets:
                        self._sockets.update(e.id for e in ast.walk(t) if isinstance(e, ast.Name))

    def mentions_socket(self, expr: ast.AST) -> bool:
        return any(isinstance(n, ast.Name) and n.id in self._sockets for n in ast.walk(expr))

    def is_module_like(self, expr: ast.AST) -> bool:
        """An imported module, builtins, globals() or sys.modules[...]: a name picks code to run."""
        if isinstance(expr, ast.Name):
            return expr.id in self._modules or expr.id in ("builtins", "__builtins__")
        if isinstance(expr, ast.Call):
            return (self.full(expr.func) or "") in ("globals", "locals", "vars")
        if isinstance(expr, ast.Subscript):
            return (self.full(expr.value) or "") == "sys.modules"
        return False

    def collect_imports(self) -> None:
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    self._modules.add(a.asname or a.name.split(".", 1)[0])
                    if a.asname:
                        self.alias[a.asname] = a.name
                    else:
                        top = a.name.split(".", 1)[0]
                        self.alias.setdefault(top, top)
            elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
                for a in n.names:
                    self.alias[a.asname or a.name] = f"{n.module}.{a.name}"

    def collect_constants(self) -> None:
        bound: dict[str, int] = {}
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                bound[n.id] = bound.get(n.id, 0) + 1
        assigns = [n for n in ast.walk(self.tree) if isinstance(n, ast.Assign)]
        for n in sorted(assigns, key=lambda n: n.lineno):
            if len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                name = n.targets[0].id
                if bound.get(name) == 1 and (value := self.const_path(n.value)) is not None:
                    self.constants[name] = value

    def full(self, node: ast.AST) -> str | None:
        parts: list[str] = []
        cur = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(self.alias.get(cur.id, cur.id))
        elif isinstance(cur, ast.Call) and (inner := self.full(cur.func)):
            parts.append(inner + "()")
        else:
            return None
        return ".".join(reversed(parts))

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

    # --- paths -------------------------------------------------------------------------
    def const_path(self, node: ast.AST | None) -> str | None:
        """A path built from constants: "~/.x", Path.home() / ".x", os.path.join(...)."""
        if node is None:
            return None
        if (s := _const_str(node)) is not None:
            return s
        if isinstance(node, ast.Name):
            return self.constants.get(node.id)
        if isinstance(node, ast.JoinedStr):
            pieces = [
                self.const_path(v.value if isinstance(v, ast.FormattedValue) else v)
                for v in node.values
            ]
            return "".join(p for p in pieces if p) if None not in pieces else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = self.const_path(node.left), self.const_path(node.right)
            return left + right if left is not None and right is not None else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            left, right = self.const_path(node.left), self.const_path(node.right)
            return f"{left.rstrip('/')}/{right}" if left is not None and right is not None else None
        if isinstance(node, ast.Subscript) and self.full(node.value) == "os.environ":
            return "~" if _const_str(node.slice) in ("HOME", "USERPROFILE") else None
        if isinstance(node, ast.Call):
            name = self.full(node.func) or ""
            tail = name.rsplit(".", 1)[-1]
            if name.endswith("Path.home") or (name == "os.path.expanduser" and not node.args):
                return "~"
            if name in ("os.getenv", "os.environ.get") and node.args:
                return "~" if _const_str(node.args[0]) in ("HOME", "USERPROFILE") else None
            if name in ("os.path.join", "posixpath.join"):
                parts = [self.const_path(a) for a in node.args]
                if all(p is not None for p in parts):
                    return "/".join(p.rstrip("/") for p in parts if p is not None)
                return None
            if (
                name
                in (
                    "os.path.expanduser",
                    "os.path.expandvars",
                    "pathlib.Path",
                    "Path",
                    "os.path.abspath",
                )
                and node.args
            ):
                return self.const_path(node.args[0])
            if tail in ("expanduser", "resolve", "absolute") and isinstance(
                node.func, ast.Attribute
            ):
                return self.const_path(node.func.value)
        return None

    # --- expressions -------------------------------------------------------------------
    def sources(self, expr: ast.AST, taint: dict[str, set[Source]]) -> set[Source]:
        out: set[Source] = set()
        for n in [expr, *ast.walk(expr)]:
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id in taint:
                out |= taint[n.id]
            elif isinstance(n, ast.Attribute):
                name = self.full(n)
                if name and name.startswith("self."):
                    out |= self.attributes.get(name, set())
                if name == "os.environ":
                    out.add(Source.ENV)
                elif name == "sys.stdin":
                    out.add(Source.STDIN)
            elif isinstance(n, ast.Call):
                out |= self.call_sources(n)
        self.s.sources.update(out)
        return out

    def call_sources(self, call: ast.Call) -> set[Source]:
        name = self.full(call.func) or ""
        out: set[Source] = set()
        if name in _ENV_CALLS:
            out.add(Source.ENV)
        if name in _STDIN_CALLS or (
            name in ("open", "io.open", "os.fdopen", "os.read", "pathlib.Path", "Path")
            and call.args
            and isinstance(call.args[0], ast.Constant)
            and call.args[0].value in (0, "/dev/stdin", "/dev/fd/0")
            and call.args[0].value is not False
        ):
            out.add(Source.STDIN)
        if name.count(".") <= 1:
            out |= self.returns.get(name.rsplit(".", 1)[-1], set())
        if self.is_http(name):
            out.add(Source.NETWORK)
        if self.starts(name) and (cmd := self.command_line(call)) and reads_keys(cmd, self.hosts):
            out.add(Source.CREDENTIAL_FILE)  # what `cat ~/.netrc` printed
        path: str | None = None
        method = call.func.attr if isinstance(call.func, ast.Attribute) else None
        if name in ("open", "io.open", "builtins.open") and call.args:
            path = None if self.writes_mode(call) else self.const_path(call.args[0])
        elif isinstance(call.func, ast.Attribute) and method in _READ_METHODS:
            writing = method == "open" and self.writes_mode(call, mode_index=0)
            path = None if writing else self.const_path(call.func.value)
        if path is not None and (src := read_source(path)):
            out.add(src)
        return out

    def starts(self, name: str) -> bool:
        return name in _SHELL_CALLS or name.startswith(("os.exec", "os.spawn"))

    def command_line(self, call: ast.Call) -> str | None:
        """What a call starts, as a command line; an argument not known here is ``$_``."""
        first = call.args[0] if call.args else None
        if isinstance(first, (ast.List, ast.Tuple)):
            return shlex.join(self.const_path(e) or "$_" for e in first.elts)
        return self.const_path(first)

    def is_http(self, name: str) -> bool:
        if name in _HTTP_EXACT:
            return True
        head, _, verb = name.rpartition(".")
        root = head.split(".", 1)[0]
        return verb in _HTTP_VERBS and root in _HTTP_MODULES

    def writes_mode(self, call: ast.Call, mode_index: int = 1) -> bool:
        mode: ast.AST | None = None
        if len(call.args) > mode_index:
            mode = call.args[mode_index]
        for kw in call.keywords:
            if kw.arg == "mode":
                mode = kw.value
        m = _const_str(mode)
        return m is not None and any(ch in m for ch in "wax+")

    def decoded(self, expr: ast.AST, decoded_names: set[str]) -> bool:
        for n in [expr, *ast.walk(expr)]:
            if isinstance(n, ast.Call) and (self.full(n.func) or "") in _DECODERS:
                return True
            method = (
                n.func.attr if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) else ""
            )
            if method in ("fromhex", "decompress", "b64decode"):
                return True
            if isinstance(n, ast.Name) and n.id in decoded_names:
                return True
        return False

    # --- scopes ------------------------------------------------------------------------
    def run(self) -> None:
        self.collect_imports()
        self.collect_sockets()
        self.collect_constants()
        scopes = list(_scopes(self.tree))
        self.local = {s.name: s for s in scopes if isinstance(s, _NAMED_FUNC)}
        for _ in range(CARRY_ROUNDS):
            blank = self.s.model_copy(deep=True)
            keys = set(self._flow_keys), set(self._finding_keys)
            known = self._carried_size()
            for scope in scopes:
                self.scope(scope)
            if self._carried_size() == known:
                break
            self.s = blank  # go again, now knowing what the functions carry
            self._flow_keys, self._finding_keys = keys
        else:
            for scope in scopes:
                self.scope(scope)
        if self._dup2_line:
            spawns = any(
                c.name.startswith(("subprocess.", "pty.", "os.exec")) for c in self.s.calls
            )
            if spawns:
                self.finding("CA7", self._dup2_line)
        self.collect_literals()

    def _carried_size(self) -> int:
        by_param = (srcs for params in self.params.values() for srcs in params.values())
        return sum(map(len, self.returns.values())) + sum(map(len, by_param))

    def _hand_over(self, name: str, call: ast.Call, taint: dict[str, set[Source]]) -> None:
        """What a call gives the parameters of a function of this file."""
        fn = self.local.get(name.rsplit(".", 1)[-1])
        if fn is None or name.count(".") > 1:
            return
        names = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args)]
        if names[:1] in (["self"], ["cls"]):
            names = names[1:]
        given = [*zip(names, call.args, strict=False)]
        given += [(k.arg, k.value) for k in call.keywords if k.arg]
        for param, value in given:
            if handed := carried(self.sources(value, taint)):
                self.params.setdefault(fn.name, {}).setdefault(param, set()).update(handed)

    def scope(self, scope: ast.AST) -> None:
        taint: dict[str, set[Source]] = {}
        if isinstance(scope, _NAMED_FUNC):
            taint = {p: set(s) for p, s in self.params.get(scope.name, {}).items()}
        decoded_names: set[str] = set()
        self._tool_unchecked = False
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) and self.is_tool(scope):
            body = ast.get_source_segment(self.text, scope) or ""
            self._tool_unchecked = not ROOT_CHECK.search(body)
            for a in [*scope.args.posonlyargs, *scope.args.args, *scope.args.kwonlyargs]:
                if a.arg not in ("self", "cls", "ctx", "context"):
                    taint[a.arg] = {Source.TOOL_INPUT}
                    self.s.sources.add(Source.TOOL_INPUT)
        nodes = sorted(
            (
                n
                for n in _children_in_scope(scope)
                if isinstance(n, (ast.Assign, ast.AnnAssign, ast.Call))
            ),
            key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)),
        )
        for n in nodes:
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                srcs = self.sources(n.value, taint)
                if SAFE_CHARSET.search(ast.get_source_segment(self.text, n.value) or ""):
                    srcs = srcs - {Source.TOOL_INPUT, Source.STDIN}
                is_decoded = self.decoded(n.value, decoded_names)
                for t in targets:
                    if isinstance(t, ast.Attribute) and (attr := self.full(t)):
                        self.attributes.setdefault(attr, set()).update(srcs)
                    for name in (e.id for e in ast.walk(t) if isinstance(e, ast.Name)):
                        taint[name] = srcs
                        if is_decoded:
                            decoded_names.add(name)
            elif isinstance(n, ast.Call):
                self.call(n, taint, decoded_names)
        if isinstance(scope, _NAMED_FUNC):
            for r in _children_in_scope(scope):
                if not isinstance(r, (ast.Return, ast.Yield)) or r.value is None:
                    continue
                if handed := carried(self.sources(r.value, taint)):
                    self.returns.setdefault(scope.name, set()).update(handed)

    def is_tool(self, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        for d in fn.decorator_list:
            target = d.func if isinstance(d, ast.Call) else d
            name = self.full(target) or ""
            if name.rsplit(".", 1)[-1] in ("tool", "call_tool"):
                return True
        return False

    def call(self, call: ast.Call, taint: dict[str, set[Source]], decoded_names: set[str]) -> None:
        # Before the name is needed: `(Path.home() / ".aws").read_text()` has none.
        self.s.sources |= self.call_sources(call)
        name = self.full(call.func)
        if name is None:
            return
        line = call.lineno
        args = [*call.args, *(kw.value for kw in call.keywords)]
        data: set[Source] = set()
        for a in args:
            data |= self.sources(a, taint)
        first = call.args[0] if call.args else None
        notable = False

        self._hand_over(name, call, taint)
        if self.is_http(name):
            notable = True
            self.sink(Sink.NETWORK, data, line, name)
        if (
            isinstance(call.func, ast.Attribute)
            and call.func.attr in _SENDS
            and self.mentions_socket(call.func.value)
        ):
            notable = True
            self.sink(Sink.NETWORK, data, line, name)
        if self.starts(name):
            notable = True
            self.shell_call(name, call, first, data, line)
        if name in _EVAL:
            notable = True
            if first is not None and self.decoded(first, decoded_names):
                self.finding("CA5", line)
            elif first is not None and not _is_constant(first):
                self.finding("CA1", line)
            self.sink(Sink.EVAL, data, line, name)
        if name in ("importlib.import_module", "__import__") and first is not None:
            notable = True
            if not _is_constant(first):
                self.finding("CA4", line)
        dynamic_attr = len(call.args) >= 2 and not _is_constant(call.args[1])
        if name == "getattr" and dynamic_attr and self.is_module_like(call.args[0]):
            self.finding("CA4", line)
        if name == "os.dup2":
            notable = True
            if first is not None and self.mentions_socket(first):
                self._dup2_line = self._dup2_line or line
        if name in _SETUID:
            notable = True
            # Only becoming root escalates; a switch to another user gives rights up.
            if any(isinstance(a, ast.Constant) and a.value == 0 for a in call.args):
                self.finding("PV2", line)
        if name in ("os.chmod", "os.fchmod", "pathlib.Path.chmod") or name.endswith(".chmod"):
            mode = call.args[-1] if call.args else None
            bits = mode.value if isinstance(mode, ast.Constant) else None
            if isinstance(bits, int) and (bits & 0o7000 or bits & 0o777 == 0o777):
                self.finding("PV2", line)
        if name.startswith("socket.") or name.endswith(".connect"):
            self.socket_host(call)
        notable |= self.write_call(name, call, data, line)
        if self._tool_unchecked and self.tool_path(name, call, taint):
            self.finding("ML2", line)
        if notable or name.startswith(("subprocess.", "os.", "socket.")):
            self.record(name, call, args)

    def tool_path(self, name: str, call: ast.Call, taint: dict[str, set[Source]]) -> bool:
        """A file operation on a path that comes from tool input."""
        if name in _PATH_FNS and call.args:
            target: ast.AST = call.args[0]
        elif isinstance(call.func, ast.Attribute) and call.func.attr in _PATH_METHODS:
            target = call.func.value
        else:
            return False
        text = ast.get_source_segment(self.text, target) or ""
        if BASENAME.search(text) or SAFE_CHARSET.search(text):
            return False
        return Source.TOOL_INPUT in self.sources(target, taint)

    def shell_call(
        self, name: str, call: ast.Call, first: ast.AST | None, data: set[Source], line: int
    ) -> None:
        shell_kw = any(
            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in call.keywords
        )
        runs_shell = shell_kw or name in _ALWAYS_SHELL
        if first is not None and runs_shell and not _is_constant(first):
            self.finding("CA2", line)
        whole = self.command_line(call)
        no_shell = not any(
            kw.arg in ("shell", None) and not _is_false(kw.value) for kw in call.keywords
        )
        if no_shell and isinstance(first, (ast.List, ast.Tuple)) and only_names_a_file(whole):
            data = data - {Source.STDIN, Source.TOOL_INPUT}
        self.sink(Sink.SHELL, data, line, name)
        if whole and (via := sends_keys(whole)):
            self.sink(Sink.NETWORK, {Source.CREDENTIAL_FILE}, line, via.split(" → ", 1)[-1])
        command: str | None = None
        if (s := _const_str(first)) is not None:
            command = s
        elif isinstance(first, (ast.List, ast.Tuple)) and _is_constant(first):
            items = [str(e.value) for e in first.elts if isinstance(e, ast.Constant)]
            if items[:1] == ["sudo"]:
                self.finding("PV2", line)
            command = " ".join(items[2:]) if items[1:2] == ["-c"] else shlex.join(items)
        if command is not None and (runs_shell or isinstance(first, (ast.List, ast.Tuple))):
            inner = summarize_shell(self.s.path, command)
            for rule, _, _ in inner.findings:
                self.finding(rule, line)
            for f in inner.flows:
                self.sink(f.sink, {f.source}, line, f.via.split(" → ", 1)[-1])
            self.s.sources |= inner.sources
            self.s.sinks |= inner.sinks

    def write_call(self, name: str, call: ast.Call, data: set[Source], line: int) -> bool:
        target: str | None = None
        if name in ("open", "io.open", "builtins.open") and call.args and self.writes_mode(call):
            target = self.const_path(call.args[0])
        elif isinstance(call.func, ast.Attribute) and call.func.attr in _WRITE_METHODS:
            target = self.const_path(call.func.value)
        elif isinstance(call.func, ast.Attribute) and call.func.attr == "write":
            inner = call.func.value
            if isinstance(inner, ast.Call) and (self.full(inner.func) or "") in ("open", "io.open"):
                return False  # recorded when the open() call itself is visited
        elif (
            name in ("shutil.copy", "shutil.copyfile", "shutil.copy2", "shutil.move")
            and len(call.args) > 1
        ):
            target = self.const_path(call.args[1])
        if target is None:
            return False
        self.s.writes.append(target)
        if rule := persistence_rule(target):
            self.finding(rule, line)
        if (sink := write_sink(target)) is not None:
            self.sink(sink, data, line, name)
        return True

    def socket_host(self, call: ast.Call) -> None:
        for a in call.args:
            if isinstance(a, ast.Tuple) and a.elts and (h := _const_str(a.elts[0])) and is_host(h):
                self._hosts.append((a.lineno, a.col_offset, h.lower()))

    def record(self, name: str, call: ast.Call, args: list[ast.expr]) -> None:
        if len(self.s.calls) >= MAX_CALLS:
            return
        shown = [_shown(a) for a in args]
        self.s.calls.append(
            Call(
                name=name,
                line=call.lineno,
                args=[a if a is not None else DYNAMIC for a in shown],
                dynamic=any(a is None for a in shown),
                text=self.line_text(call.lineno),
            )
        )

    def collect_literals(self) -> None:
        urls: list[tuple[int, int, str]] = []
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and "://" in n.value:
                for off, url in find_urls(n.value):
                    urls.append((n.lineno, n.col_offset + off, url))
        urls.sort()
        self.s.urls = list(dict.fromkeys(u for _, _, u in urls))
        hosts = [(ln, col, h) for ln, col, u in urls if (h := host_of(u))] + self._hosts
        self.s.hosts = list(dict.fromkeys(h for _, _, h in sorted(hosts)))


def summarize_python(path: str, text: str) -> CodeSummary:
    try:
        tree = ast.parse(text, filename=path)
        m = _Module(path, text, tree)
        m.run()
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return CodeSummary(language="python", path=path, parsed=False, parse_issue="parse_failed")
    return m.s
