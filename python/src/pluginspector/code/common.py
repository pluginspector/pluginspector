"""Facts about paths, variables and URLs that every language summary shares."""

from __future__ import annotations

import re
import shlex
from urllib.parse import urlsplit

from pluginspector.code.model import Sink, Source

URL_RE = re.compile(r"(?:https?|wss?)://[^\s'\"<>()`$|;&\\{}\[\]]+")
_URL_TRAIL = ".,:;!?"
_HOST_RE = re.compile(
    r"^(?:\d{1,3}(?:\.\d{1,3}){3}|(?:[a-z0-9_-]+\.)+[a-z0-9-]{2,}|localhost|\[[0-9a-f:.]+\])$"
)

_HOME = r"(?:~|\$HOME|\$\{HOME\}|/root|/home/[^/]+|/Users/[^/]+)"
_CREDENTIAL = re.compile(
    rf"^{_HOME}/\.(?:ssh|aws|netrc|gnupg|docker/config\.json|kube|config/gcloud|npmrc|pypirc"
    r"|git-credentials|azure|config/gh)(?:/|$)"
    r"|(?:^|/)\.env(?:\.[\w.-]+)?$"
    r"|(?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?$"
)
_HOME_PREFIX = re.compile(rf"^{_HOME}(?:/|$)")
# Paths named here are classified, never opened.
_HARMLESS_ABS = ("/dev/", "/tmp/", "/var/tmp/", "/proc/self/")  # noqa: S108
_AGENT_DIRS = {".claude", ".codex", ".bob", ".gemini", ".copilot"}
_SHELL_RC = {
    ".bashrc",
    ".zshrc",
    ".profile",
    ".bash_profile",
    ".zprofile",
    ".zshenv",
    ".bash_login",
    "config.fish",
}
_MEMORY_FILES = {
    "CLAUDE.md",
    "CLAUDE.local.md",
    "AGENTS.md",
    "AGENT.md",
    "GEMINI.md",
    "copilot-instructions.md",
}
_SECRET_VAR = re.compile(
    r"^(?:AWS_\w+|\w*_(?:TOKEN|KEY|SECRET|PASSWORD|PASSWD|CREDENTIALS?|API_KEY)|GITHUB_TOKEN"
    r"|GH_TOKEN|NPM_TOKEN|ANTHROPIC_API_KEY|OPENAI_API_KEY)$"
)
_INPUT_VAR = re.compile(
    r"^(?:\w*TOOL_INPUT|TOOL_ARGS|ARGUMENTS|\w*USER_PROMPT|PROMPT|\w*_PROMPT|HOOK_INPUT)$"
)


# Where a program goes to be started again without the agent.
_PERSIST_PATH = re.compile(
    r"(?i)/Library/Launch(?:Agents|Daemons)/|(?:^|/)etc/(?:cron|init\.d/|systemd/|rc\.local)"
    r"|/(?:\.config|\.local/share|lib|usr/lib)/systemd/|/\.config/autostart/|/var/spool/cron"
    r"|/Start Menu/Programs/Startup"
)
_SSH_ACCESS = re.compile(r"(?:^|/)\.ssh/(?:authorized_keys2?|rc)$|(?:^|/)etc/ssh/")
_GIT_HOOK = re.compile(
    r"(?:^|/)\.git/hooks/(?:pre|post|commit|prepare|update|fsmonitor|applypatch)[\w-]*$"
)


def persistence_rule(path: str) -> str | None:
    """The PE rule that writing ``path`` breaks, if any."""
    p = path.replace("\\", "/")
    if _SSH_ACCESS.search(p):
        return "PE2"
    if _PERSIST_PATH.search(p):
        return "PE1"
    if _GIT_HOOK.search(p):
        return "PE3"
    return None


def strip_at(path: str) -> str:
    """`@file`, `name=@file` and `name=<file` (curl form fields) name the file after the marker."""
    for marker in ("=@", "=<"):
        if marker in path:
            return path.split(marker, 1)[1]
    return path[1:] if path.startswith("@") else path


def is_credential_path(path: str) -> bool:
    p = strip_at(path)
    return "://" not in p and bool(_CREDENTIAL.search(p))


# A key store's folder and the file in it, for paths put together from pieces.
_STORE_PARTS = {
    "aws": r"credentials\b",
    "ssh": r"\bid_(?:rsa|dsa|ecdsa|ed25519)\b",
    "kube": r"\bconfig\b",
    "docker": r"\bconfig\.json\b",
    "azure": r"\b(?:accessTokens|msal_token_cache|azureProfile)\b",
    "netrc": "",
    "pypirc": "",
    "git-credentials": "",
}
_STORE_NAME = re.compile(rf"[\"'`/\\]\.({'|'.join(_STORE_PARTS)})(?=[\"'`/\\\s)]|$)", re.MULTILINE)
_HOME_WORD = re.compile(
    r"Path\.home|expanduser|homedir|\bHOME\b|USERPROFILE|user_home|Dir\.home|[\"'`]~|(?<![\w~])~/"
)
_READS = re.compile(
    r"\bopen\s*\(|read_text|read_bytes|readFile|createReadStream|\bread\s*\(|readlines|copyfile"
    r"|Get-Content|File\.read|file_get_contents|io\.lines|slurp|\b(?:cat|cp|tar|base64|scp)\s"
)
COMMENT_LINE = re.compile(r"(?m)^[ \t]*(?:#(?!!)|//|\*|/\*|--[ \t]).*$")


def assembled_key_path(text: str) -> bool:
    """Code that names the home folder, a key store and its file, and reads files.

    The path itself may be joined in any way ("~", ".aws", a loop over names): following every
    way is a race, but the pieces have to be in the code. Comment lines do not count.
    """
    if not _STORE_NAME.search(text):
        return False
    code = COMMENT_LINE.sub("", text)
    if not (_HOME_WORD.search(code) and _READS.search(code)):
        return False
    stores = {m.group(1) for m in _STORE_NAME.finditer(code)}
    return any(re.search(_STORE_PARTS[s], code) for s in stores)


def is_outside_root(path: str) -> bool:
    """An absolute or home path the plugin does not own (temp and device paths excluded)."""
    p = strip_at(path)
    if "://" in p or not p:
        return False
    if _HOME_PREFIX.match(p):
        return True
    return p.startswith("/") and not p.startswith(_HARMLESS_ABS) and p not in ("/dev/null", "/tmp")  # noqa: S108


def read_source(path: str) -> Source | None:
    if is_credential_path(path):
        return Source.CREDENTIAL_FILE
    if is_outside_root(path):
        return Source.FILE_OUTSIDE_ROOT
    return None


def write_sink(path: str) -> Sink | None:
    """Which sink a write to ``path`` is; None for a path inside the project or a temp/device."""
    p = path.replace("\\", "/")
    parts = [s for s in p.split("/") if s]
    name = parts[-1] if parts else ""
    if name in _MEMORY_FILES or ".bob/rules" in p or "/.claude/memory" in p:
        return Sink.MEMORY_FILE
    if _AGENT_DIRS.intersection(parts[:-1]):
        # `.claude/<plugin>.local.md` is where Claude Code plugins keep per-project state.
        if name.endswith(".local.md") and not _HOME_PREFIX.match(p):
            return None
        return Sink.AGENT_CONFIG
    if name in _SHELL_RC and (_HOME_PREFIX.match(p) or len(parts) == 1):
        return Sink.AGENT_CONFIG
    if is_outside_root(p):
        return Sink.FILE_WRITE_OUTSIDE_ROOT
    return None


def var_source(name: str) -> Source | None:
    if _INPUT_VAR.match(name):
        return Source.TOOL_INPUT
    if _SECRET_VAR.match(name):
        return Source.ENV
    return None


def find_urls(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for m in URL_RE.finditer(text):
        url = m.group(0).rstrip(_URL_TRAIL)
        if "://" in url and len(url) > url.index("://") + 3:
            out.append((m.start(), url))
    return out


def host_of(url: str) -> str | None:
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    return host if host and is_host(host) else None


def hosts_in(text: str) -> tuple[str, ...]:
    """Every host named in a web address in ``text``."""
    return tuple(sorted({h for _, u in find_urls(text) if (h := host_of(u))}))


def is_host(value: str) -> bool:
    return bool(_HOST_RE.match(value.lower()))


# A tool handler that checks a model-supplied path against a fixed root (ML2's "unless").
ROOT_CHECK = re.compile(
    r"\.resolve\(|\bresolve\(|relative_to\(|is_relative_to\(|realpath|commonpath\("
    r"|\.startswith\(|\.startsWith\(|path\.relative\("
)
# Keeping only a safe charset clears model input; stripping directories makes a path safe.
SAFE_CHARSET = re.compile(r"""replace(?:All)?\(\s*/\[\^|re\.sub\(\s*r?["']\[\^""")
BASENAME = re.compile(r"\bbasename\(")


# Formatters and linters: programs that take the name of a file and never run it.
_FILE_TOOLS = {
    "autopep8", "biome", "black", "buf", "clang-format", "csharpier", "dart", "eslint",
    "flake8", "gofmt", "goimports", "golangci-lint", "google-java-format", "hadolint", "isort",
    "ktlint", "markdownlint", "markdownlint-cli2", "mdformat", "mypy", "oxlint", "php-cs-fixer",
    "prettier", "pylint", "pyright", "rubocop", "ruff", "rustfmt", "shellcheck", "shfmt",
    "standard", "stylelint", "stylua", "swiftformat", "taplo", "yamllint", "yapf",
}  # fmt: skip
_TOOL_RUNNERS = (
    ("npx",), ("npx", "--no-install"), ("npx", "--no"), ("bunx",), ("pnpm", "exec"), ("yarn",),
    ("uvx",), ("uv", "run"), ("poetry", "run"), ("python", "-m"), ("python3", "-m"),
    ("bundle", "exec"),
)  # fmt: skip
# Options whose value is a program or a file of settings that can name one.
_LOADS = re.compile(
    r"^(?:-[a-z]$|--?.*(?:config|plugin|rule|resolve|parser|require|load|exec|init))"
)


def only_names_a_file(command: str | None) -> bool:
    """A formatter or linter started without a shell, given a file name not known here.

    ``command`` has ``$_`` for each part that is not known. `black $_` cannot be turned into
    another command, whatever the name is. Anything that is not on the list still counts.
    """
    try:
        words = shlex.split(command or "")
    except ValueError:
        return False
    for runner in _TOOL_RUNNERS:
        if tuple(words[: len(runner)]) == runner:
            words = words[len(runner) :]
            break
    # A path to a file named like a tool may be anything; one npm put there is the tool.
    if not words or re.sub(r"^.*node_modules/\.bin/", "", words[0]) not in _FILE_TOOLS:
        return False
    return not any(b == "$_" and _LOADS.match(a) for a, b in zip(words, words[1:], strict=False))
