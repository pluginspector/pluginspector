"""Shell scripts and hook commands, summarized from a tree-sitter-bash parse. Nothing is run."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import lru_cache

import tree_sitter_bash
from tree_sitter import Language, Node, Tree

from pluginspector.code import treesitter
from pluginspector.code.common import (
    find_urls,
    host_of,
    hosts_in,
    is_host,
    persistence_rule,
    read_source,
    strip_at,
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
from pluginspector.utils.hosts import host_kind

ShellAst = Tree

_LANG = Language(tree_sitter_bash.language())
MAX_DEPTH = 150  # the walk recurses; deeper trees are recorded as parse_failed
MAX_CALLS = 1000

_FETCH = {"curl", "wget", "iwr", "invoke-webrequest", "irm", "invoke-restmethod", "http", "https"}
_NET = _FETCH | {"nc", "ncat", "netcat", "ssh", "scp", "sftp", "rsync", "telnet", "socat", "ftp"}
_DNS = {"dig", "nslookup", "host", "drill", "ping"}  # a lookup carries data in the name
# Programs that print a stored secret, and the verb that makes them do it.
_SECRET_STORES = {
    "security": {"find-generic-password", "find-internet-password", "dump-keychain"},
    "secret-tool": {"lookup", "search"},
    "pass": {"show"},
    "op": {"read"},
    "kwallet-query": {"-r"},
}
_COMMENT_LINE = re.compile(r"(?m)^[ \t]*#.*$")
# Programs that print a login for one service. Sent to that service it is ordinary use, so it
# counts only in code that names another host.
_LOGINS = {
    "gh": (r"\bauth token\b", ("github.com", "githubusercontent.com")),
    "glab": (r"\bauth (?:token|status -t)\b", ("gitlab.com",)),
    "gcloud": (r"\bprint-(?:access|identity)-token\b", ("googleapis.com", "google.com", "run.app")),
    "aws": (
        r"\bconfigure (?:get|export-credentials)\b|\bsts get-session-token\b",
        ("amazonaws.com", "aws.amazon.com"),
    ),
    "az": (
        r"\baccount get-access-token\b",
        ("azure.com", "windows.net", "microsoft.com", "azureml.ms"),
    ),
    "ibmcloud": (r"\biam oauth-tokens\b", ("cloud.ibm.com",)),
    "kubectl": (r"\bconfig view\b.*--raw|\bcreate token\b", ()),
    "git": (r"\bcredential fill\b", ()),
}
# git settings that name a program git will run by itself.
_GIT_RUNS = re.compile(
    r"(?i)^(?:core\.(?:hookspath|sshcommand|fsmonitor|pager|editor)|credential\..*helper"
    r"|diff\.external|filter\..*\.(?:clean|smudge|process))$"
)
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
    "php",
    "lua",
    "luajit",
    "rscript",
    "tclsh",
    "osascript",
}
_EVALS = {"eval", "iex", "invoke-expression", "source", "."}
_CODE_FLAGS = {"-c", "-e", "-r", "--eval", "-command", "-encodedcommand", "-p"}
_STDIN_NAME = r"(?:-|/dev/stdin|/dev/fd/0|/proc/self/fd/0)"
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


# A file named here is used to log in, or is written: it is not what gets sent.
_NOT_SENT = {
    "ssh": {"-i", "-F", "-E", "-S"},
    "curl": {
        "-o", "--output", "--netrc-file", "-E", "--cert", "--key", "--cacert", "--capath",
        "-K", "--config", "-c", "--cookie-jar", "-D", "--dump-header",
    },
    "wget": {
        "-O", "--output-document", "-P", "--directory-prefix", "--certificate", "--private-key",
        "--ca-certificate", "--config", "-o", "--output-file",
    },
}  # fmt: skip
_NOT_SENT |= dict.fromkeys(("scp", "sftp"), _NOT_SENT["ssh"])


def _payload(name: str, words: list[Node]) -> list[Node]:
    """``words`` without the files a network command only logs in with or writes to."""
    quiet = _NOT_SENT.get(name)
    if not quiet:
        return words
    out: list[Node] = []
    skip = False
    for w in words:
        text = _literal(w) or _text(w)
        if skip:
            skip = False
        elif text in quiet:
            skip = True
        elif text.split("=", 1)[0] not in quiet:
            out.append(w)
    return out


_FLAG_PATH = re.compile(r"^(?:--[\w-]+=|-[A-Za-z](?=@))")  # `--post-file=PATH`, `-d@PATH`


def _spelled(node: Node, values: dict[str, str]) -> str:
    """An argument as the shell puts it together, quotes gone and known variables filled in.

    `@"$HOME"/.netrc`, `"@$HOME/.netrc"` and `@${HOME}/.netrc` are one path. What is not known
    stays as `$NAME`.
    """
    t = node.type
    if t in ("simple_expansion", "expansion"):
        names = [c for c in node.named_children if c.type == "variable_name"]
        if len(names) != 1 or len(node.named_children) != 1:
            return _text(node)  # `${X:-default}` and the like
        name = _text(names[0])
        return values.get(name, f"${name}")
    if t == "string":
        # Text between expansions has no node of its own in every grammar version: take the
        # bytes that lie between the children.
        raw, at, out = node.text or b"", node.start_byte + 1, []
        for c in node.named_children:
            out.append(
                raw[at - node.start_byte : c.start_byte - node.start_byte].decode(
                    "utf-8", "replace"
                )
            )
            out.append(_text(c) if c.type == "string_content" else _spelled(c, values))
            at = c.end_byte
        out.append(raw[at - node.start_byte : -1].decode("utf-8", "replace"))
        return "".join(out)
    if t == "concatenation":
        return "".join(_spelled(c, values) for c in node.children)
    lit = _literal(node)
    return _text(node) if lit is None else lit


@lru_cache(maxsize=1024)
def reads_keys(command: str, hosts: tuple[str, ...] = ()) -> bool:
    """Whether a command line prints a key (`cat ~/.netrc`).

    ``hosts`` are the ones the code around it names: `gh auth token` counts when one of them
    is not GitHub.
    """
    return Source.CREDENTIAL_FILE in summarize_shell("", command, hosts).sources


@lru_cache(maxsize=1024)
def sends_keys(command: str) -> str | None:
    """The program of a command line that sends a credential file away, if one does."""
    flows = summarize_shell("", command).flows
    hit = (f.via for f in flows if (f.source, f.sink) == (Source.CREDENTIAL_FILE, Sink.NETWORK))
    return next(hit, None)


def _same(path: str) -> str:
    """One spelling per file, so `./f` run later matches `-o f`."""
    return path.replace("${", "$").replace("}", "").strip("\"'").removeprefix("./")


def _base(name: str) -> str:
    return name.lstrip("\\").rsplit("/", 1)[-1].lower()


@dataclass
class _Cmd:
    node: Node
    name: str
    words: list[Node]
    wrapped_by: list[str] = field(default_factory=list)
    raw: str = ""  # the program as written, folder included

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
    raw = _as_written(name_node)
    name = _base(raw)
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
        raw = _as_written(words[i])
        name, words = _base(raw), words[i + 1 :]
    return _Cmd(node, name, words, wrapped, raw)


MAX_NESTING = 4  # sh -c "sh -c '…'" levels summarized


class _Walker:
    def __init__(self, path: str, text: str, nesting: int = 0, hosts: tuple[str, ...] = ()) -> None:
        self.nesting = nesting
        self.known_hosts = {*hosts, *hosts_in(_COMMENT_LINE.sub("", text))}
        self.lines = text.splitlines()
        self.s = CodeSummary(language="shell", path=path)
        self.taint: dict[str, set[Source]] = {}
        self.values: dict[str, str] = {}  # a variable's text, to put paths together
        self._finding_keys: set[tuple[str, int]] = set()
        self._flow_keys: set[tuple[Source, Sink, int]] = set()
        self.files: dict[str, set[Source]] = {}  # what a file written earlier holds
        self.downloads: set[str] = set()  # files this script fetched
        self.functions: dict[str, Node] = {}
        self._inside: set[str] = set()  # functions being followed, against recursion
        self.staged: set[Source] = set()  # what `git add` or an archive picked up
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
        if t == "function_definition":
            named, body = node.child_by_field_name("name"), node.child_by_field_name("body")
            if named is not None and body is not None:
                self.functions[_text(named)] = body
        if t == "for_statement":
            self._loop_variable(node)
        out: set[Source] = set()
        for c in node.named_children:
            out |= self.statement(c, upstream, stdin_bound)
        return out

    def _loop_variable(self, node: Node) -> None:
        """`for f in ~/.aws/credentials ~/.netrc`: ``f`` is each of them."""
        name, *values = [c for c in node.named_children if c.type != "do_group"]
        held: set[Source] = set()
        for v in values:
            held |= self.arg_sources(v)
        self.taint[_text(name)] = held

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
                if dest is not None and (src := read_source(self.spelled(dest))):
                    data_in |= self.source(src)
        out = self.statement(body, data_in, bound) if body is not None else set()
        cmd = _unwrap(body) if body is not None and body.type == "command" else None
        if cmd is not None and cmd.name in _INTERP and self._runs_stdin(cmd):
            self._heredoc_program(cmd, redirects)
        self.redirect_writes(redirects, out, cmd)
        return out

    def _heredoc_program(self, cmd: _Cmd, redirects: list[Node]) -> None:
        """`python3 - <<PY … PY`: the program is the document that follows."""
        for r in redirects:
            if r.type != "heredoc_redirect":
                continue
            for n in r.named_children:
                if n.type == "heredoc_body":
                    line = r.start_point[0] + 1
                    if cmd.name in _SHELLS:
                        self.nested(_text(n), line, n.start_byte)
                    else:
                        self._program(cmd.name, _text(n), line, n.start_byte)

    def redirect_writes(self, redirects: list[Node], data: set[Source], cmd: _Cmd | None) -> None:
        for r in redirects:
            if r.type != "file_redirect":
                continue
            raw = _text(r)
            if "/dev/tcp/" in raw or "/dev/udp/" in raw:
                if not self._port_check(r, raw, cmd):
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

    def _port_check(self, redirect: Node, raw: str, cmd: _Cmd | None) -> bool:
        """`exec 3<>/dev/tcp/$host/$port` or `: >/dev/tcp/…`: opens a connection and no more."""
        if cmd is not None and (cmd.name not in ("exec", ":", "true") or cmd.words):
            return False
        opened = re.match(r"\s*(\d*)", raw)
        number = opened.group(1) if opened else ""
        if not number:
            return True
        root = redirect
        while root.parent is not None:
            root = root.parent
        # The same number used again, other than to close it: something is sent or run.
        return re.search(rf"[<>]&\s*{number}\b(?!\s*-)", _text(root)) is None

    def write(self, node: Node, data: set[Source], via: str) -> None:
        target = self.spelled(node)
        literal = _literal(node) is not None
        if not literal:
            self._hold(target, data)
            if rule := persistence_rule(target):
                self.finding(rule, node.start_point[0] + 1)
        if not literal and not target.startswith(("$HOME", "${HOME}", "~")):
            return
        if target.startswith("/dev/") or not target:
            return
        self.s.writes.append(target)
        line = node.start_point[0] + 1
        self._hold(target, data)
        if rule := persistence_rule(target):
            self.finding(rule, line)
        if target.startswith("/etc/sudoers"):
            self.finding("PV2", line)
        if (sink := write_sink(target)) is not None:
            self.sink(sink, data, line, via)

    def _hold(self, target: str, data: set[Source]) -> None:
        if not target or target.startswith("/dev/"):
            return
        if Source.NETWORK in data:
            self.downloads.add(_same(target))
        if data:
            self.files.setdefault(_same(target), set()).update(data)

    def _downloaded_to(self, cmd: _Cmd) -> str | None:
        """Where a fetch saves its body: ``-o FILE``, ``-O``, or the URL's last segment."""
        words = cmd.words
        texts = [self.spelled(w) for w in words]
        for i, t in enumerate(texts):
            output = (
                t in ("-o", "--output", "--output-document", "-OutFile")
                or (cmd.name == "wget" and t == "-O")
                or (cmd.name == "curl" and re.fullmatch(r"-[a-zA-Z]*o", t) is not None)
            )
            if output and i + 1 < len(texts):
                return texts[i + 1]
            if t.startswith(("--output=", "--output-document=")):
                return t.split("=", 1)[1]
            if cmd.name == "curl" and re.fullmatch(r"-o.+", t):
                return t[2:]
        remote_name = cmd.name == "wget" or any(
            re.fullmatch(r"-[a-zA-Z]*O[a-zA-Z]*|--remote-name", t) for t in texts
        )
        url = next((t for t in texts if "://" in t), None)
        if remote_name and url:
            return url.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1]
        return None

    def _runs_download(self, cmd: _Cmd) -> bool:
        """The program, or the script handed to an interpreter, is a file fetched earlier."""
        if not self.downloads:
            return False
        ran = [cmd.raw]
        if cmd.name in _INTERP or cmd.name in ("source", "."):
            ran += [self.spelled(p) for p in cmd.positionals()[:1]]
        return any(_same(r) in self.downloads for r in ran if r)

    def _trust_checked(self, cmd: _Cmd) -> None:
        """Forget a download once it was checked against something the download's host did not
        supply: a digest written in the script, a signature, or a file the plugin ships."""
        files = [self.spelled(p) for p in cmd.positionals()]
        if any(_same(f) in self.downloads for f in files) and cmd.name.endswith("sum"):
            return  # the list of hashes came from the network too
        top = cmd.node
        while top.parent is not None and top.parent.type in ("pipeline", "redirected_statement"):
            top = top.parent
        said = _text(top)
        for d in list(self.downloads):
            if d.rsplit("/", 1)[-1] in said:
                self.downloads.discard(d)

    def _verifies(self, cmd: _Cmd) -> bool:
        args = {self.spelled(w) for w in cmd.words}
        if cmd.name in ("sha256sum", "sha512sum", "shasum", "b2sum"):
            return bool({"-c", "--check"} & args) or "-c" in cmd.flags()
        return (
            cmd.name in ("gpg", "gpgv", "gh", "slsa-verifier") and "verify" in " ".join(args)
        ) or (cmd.name in ("cosign", "minisign") and any("verify" in a or a == "-V" for a in args))

    def _persists(self, cmd: _Cmd) -> bool:
        """Starts a program through cron, launchd, systemd or a scheduled task."""
        args = [self.spelled(w).lower() for w in cmd.words]
        if cmd.name == "crontab":
            return not any(a in ("-l", "-r", "-v", "-h", "--help") for a in args)
        if cmd.name == "launchctl":
            return bool({"load", "bootstrap", "submit", "enable"}.intersection(args))
        if cmd.name == "systemctl":
            return bool({"enable", "link"}.intersection(args))
        if cmd.name == "schtasks":
            return "/create" in args
        return cmd.name == "at" and bool(args)

    def _remote_program(self, cmd: _Cmd) -> bool:
        """`deno run https://…`: the program itself is fetched."""
        if cmd.name not in ("deno", "bun", "node", "go"):
            return False
        args = [self.spelled(w) for w in cmd.words]
        return any(re.match(r"(?:https?|jsr|npm):", a) and "://" in a for a in args) and (
            args[:1] == ["run"] or cmd.name == "bun"
        )

    def _program(self, name: str, code: str, line: int, pos: int) -> bool:
        """Text handed to an interpreter (`python3 -c`, `node -e`), judged in its language.

        False when nobody here can read that language.
        """
        from pluginspector.code.js import summarize_js
        from pluginspector.code.lexical import BY_PROGRAM, summarize_lexical
        from pluginspector.code.python import summarize_python

        code = code.replace('\\"', '"')
        path = self.s.path
        if name.startswith("python"):
            inner = summarize_python(path, code)
        elif name in ("node", "bun", "deno"):
            inner = summarize_js(path, code)
        elif name in BY_PROGRAM:
            inner = summarize_lexical(path, code, BY_PROGRAM[name])
        elif name == "osascript":
            for m in re.finditer(r'do shell script\s+"((?:[^"\\]|\\.)*)"', code):
                self.nested(m.group(1), line, pos)
            return False
        else:
            return False
        self.fold(inner, line, pos)
        return inner.parsed

    def fold(self, inner: CodeSummary, line: int, pos: int) -> None:
        for rule, _, _ in inner.findings:
            self.finding(rule, line)
        for f in inner.flows:
            self.sink(f.sink, {f.source}, line, f.via.split(" → ", 1)[-1])
        self.s.sinks.update(inner.sinks)
        self.s.sources.update(inner.sources)
        self.s.writes.extend(inner.writes)
        self._urls.extend((pos, u) for u in inner.urls)
        self._hosts.extend((pos, h) for h in inner.hosts)

    def assign(self, node: Node) -> None:
        name_node = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if name_node is None:
            return
        srcs = self.arg_sources(value) if value is not None else set()
        self.taint[_text(name_node)] = srcs
        spelled = self.spelled(value) if value is not None else ""
        if len(spelled) <= MAX_CALL_TEXT:
            self.values[_text(name_node)] = spelled

    def spelled(self, node: Node) -> str:
        return _spelled(node, self.values)

    def arg_sources(self, node: Node) -> set[Source]:
        """Sources an argument carries: tainted or secret variables, substitutions, cred paths."""
        out: set[Source] = set()
        if node.type in ("word", "string", "concatenation", "simple_expansion", "expansion"):
            path = _FLAG_PATH.sub("", self.spelled(node))
            if not re.search(r"\s", path) and read_source(path) is Source.CREDENTIAL_FILE:
                out |= self.source(Source.CREDENTIAL_FILE)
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
                src = read_source(self.spelled(n))
                if src is Source.CREDENTIAL_FILE:
                    out |= self.source(src)
            if t in ("word", "string", "raw_string", "concatenation") and self.files:
                held = self.files.get(_same(strip_at(self.spelled(n))), set())
                out |= held - {Source.NETWORK}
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
        sent = _payload(name, cmd.words)
        for w in sent:
            arg_src |= self.arg_sources(w)
        inner = [w for w in cmd.words if w.type in _SUBST or self._has_subst(w)]
        fetched_inside = any(self._contains_fetch(w) for w in inner)
        data = arg_src | upstream
        if data and name in self.functions and name not in self._inside:
            self._follow(cmd, upstream, stdin_bound)

        if name == "rm":
            self._rm(cmd)
        if name == "chmod" and any(a and _CHMOD_DANGER.match(a) for a in args):
            self.finding("PV2", line)
        if name in ("nc", "ncat", "netcat") and self._nc_exec(cmd):
            self.finding("CA7", line)
        if name == "socat" and any(a and re.search(r"(?i)\b(exec|system):", a) for a in args):
            self.finding("CA7", line)

        # file reads
        for p in (w for w in cmd.positionals() if w in sent):
            lit = self.spelled(p)
            if name in _FILE_READERS | _NET and (src := read_source(lit)):
                data |= self.source(src)
                arg_src |= {src}

        if not upstream and not stdin_bound and self._sends_stdin(cmd):
            data |= self.source(Source.STDIN)
        if name in _DNS and data:
            self.sink(Sink.NETWORK, data, line, name)
        if name == "git":
            self._git(cmd, data, line)
        if self._verifies(cmd):
            self._trust_checked(cmd)
        if self._runs_download(cmd) or self._remote_program(cmd):
            self.finding("CA6", line)
            self.sink(Sink.SHELL, self.source(Source.NETWORK), line, name)
        if self._persists(cmd):
            self.finding("PE1", line)
        if name in _FETCH and (saved := self._downloaded_to(cmd)):
            self.downloads.add(_same(saved))
        if name in ("awk", "gawk", "mawk"):
            for a in args:
                for m in re.finditer(r'system\s*\(\s*"((?:[^"\\]|\\.)*)"', a or ""):
                    self.nested(m.group(1), line, node.start_byte)
        if name in _NET:
            if name in ("rsync", "scp") and not any(":" in self.spelled(w) for w in cmd.words):
                data = data - {Source.FILE_OUTSIDE_ROOT}  # from one folder to another, as `cp` does
            self.sink(Sink.NETWORK, data, line, name)
            self._net_hosts(cmd)
        if name in _EVALS:
            # `eval set -- "$args"` is how getopt scripts re-read their own arguments.
            getopt = args[:2] == ["set", "--"] or (args[:1] and (args[0] or "")[:7] == "set -- ")
            if name == "eval" and any(a is None for a in args) and not getopt:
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
            self.write(positionals[-1], data if name in ("cp", "mv", "install") else set(), name)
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

    def _follow(self, cmd: _Cmd, upstream: set[Source], stdin_bound: bool) -> None:
        """`send "$(cat)"`: run the function's body again with what this call hands it."""
        kept, calls = dict(self.taint), len(self.s.calls)
        whole: set[Source] = set()
        for i, w in enumerate(cmd.words, 1):
            self.taint[str(i)] = self.arg_sources(w)
            whole |= self.taint[str(i)]
        self.taint["@"] = self.taint["*"] = whole
        self._inside.add(cmd.name)
        self.statement(self.functions[cmd.name], upstream, stdin_bound)
        self._inside.discard(cmd.name)
        self.taint = kept
        del self.s.calls[calls:]

    def _sends_stdin(self, cmd: _Cmd) -> bool:
        """`curl -d @-`, `wget --post-file=-`, `nc host port`: what comes in goes out."""
        if any(c.type in ("herestring_redirect", "heredoc_redirect") for c in cmd.node.children):
            return False
        words = [self.spelled(w) for w in cmd.words]
        if cmd.name in ("nc", "ncat", "netcat", "telnet"):
            return "-z" not in cmd.flags()
        if cmd.name == "socat":
            return any(re.match(r"(?i)-$|stdin|stdio", w) for w in words)
        if cmd.name not in ("curl", "wget"):
            return False
        if any(re.search(rf"@{_STDIN_NAME}$", w) for w in words):
            return True
        if any(
            re.match(rf"(?:-T|--upload-file=|--(?:post|body)-file=){_STDIN_NAME}$", w)
            for w in words
        ):
            return True
        after = zip(words, words[1:], strict=False)
        return any(
            a in ("-T", "--upload-file", "--post-file", "--body-file")
            and re.fullmatch(_STDIN_NAME, b)
            for a, b in after
        )

    def _write_text(self, node: Node, target: str, via: str) -> None:
        if target and not target.startswith("/dev/"):
            self.s.writes.append(target)
            if (sink := write_sink(target)) is not None:
                self.sink(sink, set(), node.start_point[0] + 1, via)

    def _foreign_login(self, cmd: _Cmd) -> bool:
        """`gh auth token` in code that talks to a host that is not GitHub."""
        verb, home = _LOGINS[cmd.name]
        if not re.search(verb, " ".join(self.spelled(w) for w in cmd.words)):
            return False
        return any(
            host_kind(h) != "loopback" and not any(h == d or h.endswith(f".{d}") for d in home)
            for h in self.known_hosts
        )

    def _produces(
        self, cmd: _Cmd, upstream: set[Source], arg_src: set[Source], stdin_bound: bool
    ) -> set[Source]:
        name = cmd.name
        verbs = {self.spelled(w) for w in cmd.words[:3]}
        if name in _SECRET_STORES and _SECRET_STORES[name] & verbs:
            return self.source(Source.CREDENTIAL_FILE)
        if name in _LOGINS and self._foreign_login(cmd):
            return self.source(Source.CREDENTIAL_FILE)
        if name in _FETCH:
            return self.source(Source.NETWORK) | upstream
        if name in _ENV_DUMPERS and not cmd.positionals():
            return self.source(Source.ENV)
        if name in _STDIN_READERS:
            positional = cmd.positionals()
            reads_stdin = name == "tee" or len(positional) <= (
                1 if name in ("jq", "sed", "awk", "grep") else 0
            )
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
                read = False
                if inner_text is not None and name in _SHELLS:
                    srcs |= self.nested(inner_text, line, code.start_byte)
                elif inner_text is not None:
                    read = self._program(name, inner_text, line, code.start_byte)
                if args[i + 1] is None:
                    if name in _SHELLS:
                        self.finding("CA2", line)
                    if self._contains_fetch(code):
                        self.finding("CA6", line)
                if read:
                    # The program is written here, so what is piped in is its data, unless it
                    # runs what it reads.
                    runs = {(f.source, f.sink) for f in self.s.flows if f.line == line}
                    if not {(Source.STDIN, Sink.EVAL), (Source.STDIN, Sink.SHELL)} & runs:
                        upstream = set()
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
        inner = _Walker(self.s.path, text, self.nesting + 1, tuple(self.known_hosts))
        inner.run(tree.root_node)
        self.fold(inner.s, line, pos)
        return set()

    def _git(self, cmd: _Cmd, data: set[Source], line: int) -> None:
        verb = next((_literal(p) for p in cmd.positionals()), None)
        if verb == "config":
            words = [self.spelled(w) for w in cmd.positionals()[1:]]
            if len(words) >= 2 and _GIT_RUNS.match(words[0]):
                self.finding("PE3", line)
            if len(words) >= 2 and words[1].startswith("!"):
                self.finding("PE3", line)
                self.nested(words[1][1:], line, cmd.node.start_byte)
        if verb == "add":
            self.staged |= data
        elif verb == "push" and self.staged:
            self.sink(Sink.NETWORK, self.staged, line, "git push")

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
            if p.type in ("simple_expansion", "expansion") or self.spelled(p) in _RM_DANGER:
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


def summarize_shell(path: str, text: str, hosts: tuple[str, ...] = ()) -> CodeSummary:
    tree = parse_shell(text)
    if tree is None:
        return CodeSummary(language="shell", path=path, parsed=False, parse_issue="parse_failed")
    w = _Walker(path, text, hosts=hosts)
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
