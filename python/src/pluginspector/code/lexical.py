"""Languages without a full parser here: PowerShell, batch, Ruby, Perl, PHP, Lua, Go, awk, R, Tcl.

A line-by-line reading that knows how each language names the few things that matter (fetch,
read a file, run a command, evaluate text, write a file) and carries what a variable holds from
one line to the next. It is coarser than the parsers for shell, Python and JavaScript, and it
exists so that a script in another language is judged rather than passed over in silence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from pluginspector.code.common import (
    find_urls,
    host_of,
    persistence_rule,
    read_source,
    var_source,
    write_sink,
)
from pluginspector.code.model import MAX_CALL_TEXT, Call, CodeSummary, Flow, Sink, Source

LexicalLang = Literal["powershell", "batch", "ruby", "perl", "php", "lua", "go", "awk", "r", "tcl"]
MAX_LINES = 20_000
MAX_LINE = 4000

BY_SUFFIX: dict[str, LexicalLang] = {
    ".ps1": "powershell", ".psm1": "powershell", ".bat": "batch", ".cmd": "batch",
    ".rb": "ruby", ".pl": "perl", ".pm": "perl", ".php": "php", ".lua": "lua", ".go": "go",
    ".awk": "awk", ".r": "r", ".tcl": "tcl",
}  # fmt: skip
BY_PROGRAM: dict[str, LexicalLang] = {
    "pwsh": "powershell", "powershell": "powershell", "cmd": "batch", "ruby": "ruby",
    "perl": "perl", "php": "php", "lua": "lua", "luajit": "lua", "go": "go", "awk": "awk",
    "gawk": "awk", "mawk": "awk", "rscript": "r", "tclsh": "tcl",
}  # fmt: skip


@dataclass(frozen=True)
class _Spec:
    comment: str
    fetch: str = r"(?!)"  # talks to the network
    read: str = r"(?!)"  # reads a file: its path is judged
    env: str = r"(?!)"  # group 1, when present, is the variable's name
    evals: str = r"(?!)"
    runs: str = r"(?!)"
    write: str = r"(?!)"
    decode: str = r"(?!)"
    stdin: str = r"(?!)"
    insensitive: bool = False
    compiled: dict[str, re.Pattern[str]] = field(default_factory=dict, compare=False, hash=False)

    def rx(self, name: str) -> re.Pattern[str]:
        if name not in self.compiled:
            flags = re.IGNORECASE if self.insensitive else 0
            self.compiled[name] = re.compile(getattr(self, name), flags)
        return self.compiled[name]


_SPECS: dict[str, _Spec] = {
    "powershell": _Spec(
        comment=r"^\s*#",
        fetch=r"\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm|curl|wget|Start-BitsTransfer)\b"
        r"|\.(?:DownloadString|DownloadFile|DownloadData|UploadString|UploadFile|UploadData"
        r"|GetStringAsync|PostAsync)\b|Net\.Sockets\.TcpClient|\bSend-MailMessage\b",
        read=r"\b(?:Get-Content|gc|cat|type)\b|ReadAll(?:Text|Bytes|Lines)",
        env=r"\$env:(\w+)|\b(?:Get-ChildItem|gci|dir|ls)\s+env:",
        evals=r"\b(?:Invoke-Expression|iex)\b|\[scriptblock\]::Create",
        runs=r"\b(?:Start-Process|saps|cmd(?:\.exe)?\s+/c)\b|(?:^|[;|{(]\s*)&\s*[\"'$(]",
        write=r"\b(?:Set-Content|Add-Content|Out-File|Copy-Item|Move-Item|cp|New-Item)\b"
        r"|WriteAll(?:Text|Bytes|Lines)|>>?",
        decode=r"FromBase64String",
        stdin=r"\[Console\]::(?:In|OpenStandardInput)|\$input\b|Read-Host",
        insensitive=True,
    ),
    "batch": _Spec(
        comment=r"^\s*(?:@?rem\b|::)",
        fetch=r"\b(?:curl|wget|bitsadmin|certutil\b.*-urlcache|ftp|tftp)\b",
        read=r"\b(?:type|more|copy|xcopy)\b",
        env=r"%(\w+)%",
        runs=r"^\s*@?(?:call\s+(?!:)|start\s)|\b(?:powershell|pwsh|mshta|rundll32|regsvr32|wscript"
        r"|cscript)\b",
        write=r">>?|\b(?:copy|move|xcopy)\b",
        decode=r"certutil\b.*-decode",
        insensitive=True,
    ),
    "ruby": _Spec(
        comment=r"^\s*#",
        fetch=r"\bNet::(?:HTTP|FTP|SMTP)\b|\b(?:URI|OpenURI)\.open\b|\bURI\([^)]*\)\.(?:read|open)"
        r"|\b(?:HTTParty|Faraday|RestClient|Excon|Typhoeus)\b|\bTCPSocket\b|\bopen\(\s*[\"']https?:",
        read=r"\b(?:File|IO)\.(?:read|binread|open|readlines|foreach)\b",
        env=r"\bENV\[\s*[\"'](\w+)[\"']\s*\]|\bENV\.fetch\(\s*[\"'](\w+)|\bENV\.(?:to_h|to_a|map)",
        evals=r"\b(?:instance_|class_|module_)?eval\b",
        runs=r"\b(?:system|exec|spawn)\b|\bIO\.popen\b|\bOpen3\.|`|%x[\[({|]",
        write=r"\bFile\.(?:write|binwrite|open)\b|\bFileUtils\.(?:cp|mv|install|ln)",
        decode=r"\bBase64\.\w*decode64\b|\.unpack1?\(\s*[\"']m",
        stdin=r"\b(?:STDIN|\$stdin)\.|\bgets\b",
    ),
    "perl": _Spec(
        comment=r"^\s*#",
        fetch=r"\b(?:LWP::|HTTP::Tiny|IO::Socket|Net::)|\bget(?:store|print)?\s*\(\s*[\"']https?:"
        r"|->(?:get|post|request|mirror)\b",
        read=r"\bopen\b|\bslurp\b|\bread_file\b",
        env=r"\$ENV\{\s*[\"']?(\w+)[\"']?\s*\}|%ENV\b",
        evals=r"\beval\b(?!\s*\{)",
        runs=r"\b(?:system|exec)\b|`|\bqx\b|\bopen\b[^;]*\|",
        write=r"\bopen\b[^;]*[\"']\s*\+?>|\bcopy\s*\(|\bmove\s*\(",
        decode=r"\bdecode_base64\b",
        stdin=r"<STDIN>",
    ),
    "php": _Spec(
        comment=r"^\s*(?://|#|\*)",
        fetch=r"\bcurl_(?:init|exec|setopt)\b|\bfsockopen\b|\bstream_socket_client\b"
        r"|\b(?:file_get_contents|fopen|copy|readfile)\s*\(\s*[\"']https?:",
        read=r"\b(?:file_get_contents|fopen|readfile|file)\s*\(",
        env=r"\bgetenv\(\s*(?:[\"'](\w+)[\"'])?|\$_(?:ENV|SERVER)\[\s*[\"'](\w+)",
        evals=r"\b(?:eval|assert|create_function)\s*\(",
        runs=r"\b(?:shell_exec|exec|system|passthru|popen|proc_open)\s*\(|`",
        write=r"\bfile_put_contents\s*\(|\bcopy\s*\(|\brename\s*\(",
        decode=r"\b(?:base64_decode|gzinflate|str_rot13|gzuncompress)\s*\(",
        stdin=r"php://stdin|\bSTDIN\b",
    ),
    "lua": _Spec(
        comment=r"^\s*--",
        fetch=r"\brequire\s*\(?\s*[\"'](?:socket|http|ssl|resty)|\bhttps?\.request\b"
        r"|\bsocket\.(?:tcp|connect)\b",
        read=r"\bio\.(?:open|lines)\b",
        env=r"\bos\.getenv\s*\(?\s*[\"'](\w+)",
        evals=r"\b(?:loadstring|load)\s*\(",
        runs=r"\bos\.execute\b|\bio\.popen\b",
        write=r"\bio\.open\s*\([^)]*,\s*[\"'][wa]",
        stdin=r"\bio\.(?:read|stdin)\b",
    ),
    "go": _Spec(
        comment=r"^\s*//",
        fetch=r"\bhttp\.(?:Get|Post|PostForm|NewRequest\w*)\b|\bnet\.Dial\w*\b",
        read=r"\b(?:os|ioutil)\.(?:ReadFile|Open)\b",
        env=r"\bos\.(?:Getenv|LookupEnv)\(\s*\"(\w+)\"|\bos\.Environ\(\)",
        runs=r"\bexec\.Command(?:Context)?\b|\bsyscall\.Exec\b",
        write=r"\b(?:os|ioutil)\.(?:WriteFile|Create|OpenFile)\b",
        decode=r"\bbase64\.\w+Encoding\.DecodeString\b",
        stdin=r"\bos\.Stdin\b",
    ),
    "awk": _Spec(
        comment=r"^\s*#",
        fetch=r"/inet/",
        env=r"\bENVIRON\[\s*\"(\w+)\"",
        runs=r"\bsystem\s*\(|\|\s*getline|\|\s*\"",
    ),
    "r": _Spec(
        comment=r"^\s*#",
        fetch=r"\b(?:download\.file|url|curl|GET|POST|httr2?::\w+)\s*\(",
        read=r"\b(?:readLines|readRDS|read\.\w+|scan|file)\s*\(",
        env=r"\bSys\.getenv\(\s*(?:[\"'](\w+)[\"'])?",
        evals=r"\beval\s*\(|\bsource\s*\(",
        runs=r"\b(?:system2?|shell)\s*\(",
        write=r"\b(?:writeLines|cat|file\.copy|saveRDS)\s*\(",
    ),
    "tcl": _Spec(
        comment=r"^\s*#",
        fetch=r"\bhttp::geturl\b|\bsocket\b",
        read=r"\bopen\b",
        env=r"\$(?:::)?env\((\w+)\)",
        evals=r"\beval\b",
        runs=r"\bexec\b",
    ),
}  # fmt: skip

_STRING = re.compile(r"\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)'")
_ASSIGN = re.compile(
    r"^\s*(?:my\s+|our\s+|local\s+|var\s+|const\s+|set\s+(?:/a\s+|/p\s+)?|\[\w[\w.]*\]\s*)?"
    r"([$@%]?[A-Za-z_]\w*(?:\s*,\s*[$@%]?[A-Za-z_]\w*)*)\s*(?::=|<-|=(?![=~>]))"
)
_BARE_PATH = re.compile(r"(?:~|\$HOME|\$\{HOME\}|\$env:\w+|%\w+%)(?:[/\\][\w.@+-]+)+", re.I)
_HOME_VARS = re.compile(
    r"\$env:(?:USERPROFILE|HOME(?:PATH)?)|%(?:USERPROFILE|HOMEPATH)%|\$HOME\b|\$\{HOME\}", re.I
)
# `os.Getenv("HOME") + "/.ssh/id_rsa"`, `ENV["HOME"] + "/.aws"`: a home folder, then a string.
_HOME_CONCAT = re.compile(
    r"(?i)(?:getenv\s*\(?\s*[\"']HOME[\"']\s*\)?|ENV\s*[\[{(]\s*[\"']?HOME[\"']?\s*[\]})]"
    r"|UserHomeDir\(\)|Dir\.home)\s*[.+,]{1,2}\s*[\"']/?([^\"'\n]+)[\"']"
)
_PS_PERSIST = re.compile(
    r"(?i)\b(?:Register-ScheduledTask|New-ScheduledTask\w*|New-Service|schtasks\b.{0,40}/create)"
    r"|\bCurrentVersion\\+Run(?:Once)?\b|\breg(?:\.exe)?\s+add\b.{0,80}\\Run\b"
    r"|\\Start Menu\\Programs\\Startup"
)
_ENCODED_PS = re.compile(r"(?i)(?:^|\s)-e(?:nc(?:odedcommand)?|c)?\s+[A-Za-z0-9+/=]{40,}")
_IDENT = re.compile(r"[$@%]?[A-Za-z_]\w*")


def language_by_name(path: str) -> LexicalLang | None:
    dot = path.rfind(".")
    return BY_SUFFIX.get(path[dot:].lower()) if dot > path.rfind("/") else None


def language_by_shebang(first_line: str) -> LexicalLang | None:
    if not first_line.startswith("#!"):
        return None
    for word in reversed(re.split(r"[\s/]+", first_line[2:].strip())):
        name = re.sub(r"[\d.]+$", "", word.lower())
        if name in BY_PROGRAM:
            return BY_PROGRAM[name]
    return None


def _home(path: str) -> str:
    return _HOME_VARS.sub("~", path).replace("\\\\", "/").replace("\\", "/")


def _strings(line: str) -> list[str]:
    return [a or b for a, b in _STRING.findall(line)]


def _paths(line: str) -> list[str]:
    out = [_home(s) for s in _strings(line)]
    out += [_home(m.group(0)) for m in _BARE_PATH.finditer(line)]
    out += ["~/" + m.group(1) for m in _HOME_CONCAT.finditer(line)]
    return out


class _Reader:
    def __init__(self, path: str, text: str, lang: LexicalLang) -> None:
        self.spec = _SPECS[lang]
        self.lang = lang
        self.s = CodeSummary(language=lang, path=path)
        self.lines = text.splitlines()
        self.taint: dict[str, set[Source]] = {}
        self.files: dict[str, set[Source]] = {}  # what a file written earlier holds
        self._flows: set[tuple[Source, Sink, int]] = set()
        self._found: set[tuple[str, int]] = set()

    def finding(self, rule: str, n: int) -> None:
        if (rule, n) not in self._found:
            self._found.add((rule, n))
            self.s.findings.append((rule, n, self.lines[n - 1].strip()[:MAX_CALL_TEXT]))

    def sink(self, sink: Sink, data: set[Source], n: int, via: str) -> None:
        self.s.sinks.add(sink)
        for src in sorted(data):
            if src is Source.NETWORK and sink is Sink.NETWORK:
                continue
            if (src, sink, n) not in self._flows:
                self._flows.add((src, sink, n))
                self.s.flows.append(Flow(source=src, sink=sink, line=n, via=f"{src} → {via}"))

    def _key(self, ident: str) -> str:
        key = ident.lstrip("$@%")
        return key.lower() if self.spec.insensitive else key

    def data(self, line: str) -> set[Source]:
        out: set[Source] = set()
        spec = self.spec
        for m in spec.rx("env").finditer(line):
            name = next((g for g in m.groups() if g), None)
            src = Source.ENV if name is None else var_source(name)
            if src:
                out.add(src)
        paths = _paths(line)
        for p in paths:
            # A credential path counts wherever it stands; other files only when read.
            src = read_source(p)
            if src is Source.CREDENTIAL_FILE or (src and spec.rx("read").search(line)):
                out.add(src)
        for p, held in self.files.items():
            if p in line:
                out |= held
        if spec.rx("stdin").search(line):
            out.add(Source.STDIN)
        for ident in _IDENT.findall(line):
            out |= self.taint.get(self._key(ident), set())
        self.s.sources |= out
        return out

    def run(self) -> CodeSummary:
        spec = self.spec
        comment = re.compile(spec.comment, re.I)
        for n, raw in enumerate(self.lines[:MAX_LINES], 1):
            line = raw[:MAX_LINE]
            if not line.strip() or comment.match(line):
                continue
            self.line(line, n)
        self.urls("\n".join(self.lines[:MAX_LINES]))
        if len(self.lines) > MAX_LINES:
            self.s.parsed, self.s.parse_issue = False, "too_large"
        return self.s

    def line(self, line: str, n: int) -> None:
        spec = self.spec
        held = self.data(line)
        fetches = bool(spec.rx("fetch").search(line))
        decodes = bool(spec.rx("decode").search(line))
        if fetches:
            self.sink(Sink.NETWORK, held, n, "network call")
            self._call("network", line, n)
        produced = set(held)
        if fetches:
            produced.add(Source.NETWORK)
            self.s.sources.add(Source.NETWORK)

        assigned = _ASSIGN.match(line)
        evals = spec.rx("evals").search(line)
        if evals:
            self._call("eval", line, n)
            rest = line[evals.end() :]
            constant = not re.search(r"[$@]\w|[A-Za-z_]\w*\s*[(.\[]|\|", rest) and _strings(rest)
            if decodes:
                self.finding("CA5", n)
            elif not constant:
                self.finding("CA1", n)
            if Source.NETWORK in produced:
                self.finding("CA6", n)
            self.sink(Sink.EVAL, produced, n, evals.group(0).strip())
        if spec.rx("runs").search(line):
            self._call("shell", line, n)
            self.sink(Sink.SHELL, produced - {Source.ENV}, n, "command")
            if Source.NETWORK in produced:
                self.finding("CA6", n)
            self.embedded(line, n)
        if _PS_PERSIST.search(line):
            self.finding("PE1", n)
        if self.lang in ("powershell", "batch") and _ENCODED_PS.search(line):
            self.finding("CA5", n)
        if spec.rx("write").search(line) or (fetches and self.lang in ("powershell", "batch")):
            self.writes(line, produced, n)
        if assigned:
            for ident in re.split(r"\s*,\s*", assigned.group(1)):
                self.taint[self._key(ident)] = produced

    def writes(self, line: str, data: set[Source], n: int) -> None:
        for p in _paths(line) + re.findall(r"(?:>>?|-o|-OutFile|-Path)\s*([^\s\"'|&;]+)", line):
            p = _home(p)
            if "://" in p or "/" not in p and "." not in p and "%" not in p:
                continue
            if data:
                self.files[p.rsplit("/", 1)[-1]] = set(data)
            if rule := persistence_rule(p):
                self.finding(rule, n)
            if (sink := write_sink(p)) is not None:
                self.s.writes.append(p)
                self.sink(sink, data, n, "write")

    def embedded(self, line: str, n: int) -> None:
        """A shell command written as a string: judge it as shell."""
        from pluginspector.code.shell import summarize_shell

        candidates = _strings(line) + re.findall(r"`([^`]+)`", line)
        for text in candidates:
            if " " not in text or len(text) > MAX_LINE:
                continue
            inner = summarize_shell(self.s.path, text.replace('\\"', '"'))
            for rule, _, _ in inner.findings:
                self.finding(rule, n)
            for f in inner.flows:
                self.sink(f.sink, {f.source}, n, f.via.split(" → ", 1)[-1])
            self.s.writes.extend(inner.writes)

    def _call(self, name: str, line: str, n: int) -> None:
        self.s.calls.append(
            Call(name=name, line=n, args=[], dynamic=True, text=line.strip()[:MAX_CALL_TEXT])
        )

    def urls(self, text: str) -> None:
        urls = [u for _, u in find_urls(text)]
        self.s.urls = list(dict.fromkeys(urls))
        self.s.hosts = list(dict.fromkeys(h for u in urls if (h := host_of(u))))


def summarize_lexical(path: str, text: str, lang: LexicalLang) -> CodeSummary:
    return _Reader(path, text, lang).run()
