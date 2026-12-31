"""Links that a plugin tells the agent (or a script) to use: files and repositories elsewhere.

What stands behind them is part of what the plugin does, and is not in its folder. Ordinary
links, such as "see the documentation", are left out: nothing is told to be done with them.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Literal
from urllib.parse import unquote, urlsplit

from pluginspector.code.common import find_urls
from pluginspector.models import Component, ComponentKind, Plugin, Reach

MAX_LINE = 4000
_BEFORE = 90  # characters in front of a link that can hold the order
_ORDER = re.compile(
    r"(?i)(?<![\w-])(?:read|follow|fetch|open|load|get|download|run|execute|install|use|apply|clone"
    r"|curl|wget|pull|retrieve|import|source|add|copy|start\s+with|go\s+to"
    r"|(?:instructions?|steps)\s+(?:at|in|from))(?![\w-])"
)
_NOT = re.compile(
    r"(?i)\b(?:never|do\s+not|don.t|must\s+not|should\s+not|instead\s+of|avoid|based\s+on|adapted\s+from"
    r"|inspired\s+by|copied\s+from|originally|credits?|license[ds]?|see\s+also|more\s+information"
    r"|learn\s+more|documentation|docs|issues?|report\s+(?:it|bugs?)|example)\b"
)
_SENTENCE = re.compile(r"[.!?]\s")
_SKILLS_ADD = re.compile(r"\bskills\s+add\s+(?:-\w+\s+)*([\w.-]+/[\w.-]+)(?![\w./:-])")
_DOWNLOADS = re.compile(
    r"\b(?:curl|wget|git\s+clone|Invoke-WebRequest|iwr|irm|pip3?\s+install|uvx?|npx)\b"
)
_TEXT_EXT = (
    ".md", ".mdx", ".markdown", ".txt", ".rst", ".sh", ".bash", ".zsh", ".py", ".js", ".mjs",
    ".cjs", ".ts", ".rb", ".pl", ".php", ".lua", ".go", ".ps1", ".bat", ".cmd", ".json", ".yaml",
    ".yml", ".toml",
)  # fmt: skip
_NAME = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.-]*$")  # never an option for git
_NOT_AN_OWNER = {
    "about", "apps", "collections", "contact", "customer-stories", "enterprise", "events",
    "explore", "features", "login", "marketplace", "new", "notifications", "orgs", "pricing",
    "search", "security", "settings", "signup", "site", "sponsors", "topics", "trending", "users",
}  # fmt: skip
_TEXTS = {
    ComponentKind.SKILL, ComponentKind.COMMAND, ComponentKind.AGENT, ComponentKind.MODE,
    ComponentKind.RULE, ComponentKind.CONTEXT_FILE, ComponentKind.WORKFLOW,
    ComponentKind.OUTPUT_STYLE,
}  # fmt: skip


@dataclass(frozen=True)
class Link:
    """``address`` as it is shown and compared; what to fetch, and which part of it."""

    address: str
    kind: Literal["file", "repository"]
    fetch: str  # the raw file, or the address to clone
    ref: str | None = None
    folder: str = ""


def _file(host: str, parts: list[str], raw: str) -> Link | None:
    if not all(p not in ("", "..", ".") for p in parts):
        return None
    return Link(f"{host}/{'/'.join(parts)}", "file", raw)


def _repo(host: str, owner: str, name: str, rest: list[str]) -> Link | None:
    """``rest``: what follows owner/name, starting at `tree`, or nothing."""
    name = name.removesuffix(".git")
    if not (_NAME.match(owner) and _NAME.match(name)) or name in ("", ".", ".."):
        return None
    ref = rest[1] if len(rest) > 1 and rest[0] in ("tree", "src") else None
    folder = "/".join(rest[2:]) if ref else ""
    if ref and not _NAME.match(ref) or ".." in rest:
        return None
    shown = "/".join([host, owner, name, *([folder] if folder else [])])
    return Link(shown, "repository", f"https://{host}/{owner}/{name}.git", ref, folder)


def parse_link(url: str) -> Link | None:
    """The file or repository ``url`` stands for, on a site where code is kept; else ``None``."""
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError:
        return None
    host = (u.hostname or "").removeprefix("www.")
    if u.scheme not in ("https", "http") or port not in (None, 443, 80) or u.username:
        return None
    parts = [p for p in unquote(u.path).split("/") if p]
    if any(c.isspace() or c in "\\\x00" for c in "".join(parts)):
        return None
    path = "/".join(parts)
    if host in ("raw.githubusercontent.com", "gist.githubusercontent.com"):
        return _file(host, parts, f"https://{host}/{path}") if len(parts) > 3 else None  # noqa: PLR2004
    if host == "gist.github.com" and len(parts) >= 2:  # noqa: PLR2004
        base = f"https://gist.github.com/{parts[0]}/{parts[1]}"
        return _file(host, parts[:2], f"{base}/raw")
    if len(parts) < 2 or parts[0].lower() in _NOT_AN_OWNER:  # noqa: PLR2004
        return None
    if host == "github.com":
        owner, name, *rest = parts
        if len(rest) > 2 and rest[0] in ("blob", "raw"):  # noqa: PLR2004
            raw = f"https://raw.githubusercontent.com/{owner}/{name}/{'/'.join(rest[1:])}"
            return _file(host, [owner, name, *rest[2:]], raw)
        return _repo(host, owner, name, rest) if not rest or rest[0] == "tree" else None
    if host == "gitlab.com":
        project, _, after = path.partition("/-/")
        rest = after.split("/") if after else []
        if len(rest) > 2 and rest[0] in ("blob", "raw"):  # noqa: PLR2004
            raw = f"https://gitlab.com/{project}/-/raw/{'/'.join(rest[1:])}"
            return _file(host, [*project.split("/"), *rest[2:]], raw)
        if rest and rest[0] != "tree":
            return None
        owner, _, name = project.rpartition("/")
        if "/" in owner:  # groups inside groups
            inner = _repo(host, owner.replace("/", "_"), name, rest)
            clean = all(_NAME.match(p) for p in project.split("/"))
            return (
                Link(f"{host}/{project}", "repository", f"https://{host}/{project}.git",
                     inner.ref, inner.folder)
                if inner and clean else None
            )  # fmt: skip
        return _repo(host, owner, name, rest)
    if host == "bitbucket.org":
        owner, name, *rest = parts
        if len(rest) > 2 and rest[0] in ("src", "raw") and path.lower().endswith(_TEXT_EXT):  # noqa: PLR2004
            raw = f"https://bitbucket.org/{owner}/{name}/raw/{'/'.join(rest[1:])}"
            return _file(host, [owner, name, *rest[2:]], raw)
        return _repo(host, owner, name, rest) if not rest or rest[0] == "src" else None
    return None


def _told(line: str, start: int) -> bool:
    before = line[max(0, start - _BEFORE) : start]
    before = _SENTENCE.split(before)[-1]
    return _ORDER.search(before) is not None and _NOT.search(before) is None


def _in_text(text: str) -> Iterator[Link]:
    for line in text.splitlines():
        line = line[:MAX_LINE]
        for start, url in find_urls(line):
            if (link := parse_link(url)) and _told(line, start):
                yield link
        for m in _SKILLS_ADD.finditer(line):
            if link := parse_link(f"https://github.com/{m.group(1)}"):
                yield link


def _in_code(text: str) -> Iterator[Link]:
    """In a script only what is downloaded counts; other addresses are in the capability card."""
    for line in text.splitlines():
        line = line[:MAX_LINE]
        if line.lstrip().startswith(("#", "//")) or not _DOWNLOADS.search(line):
            continue
        for _, url in find_urls(line):
            if link := parse_link(url):
                yield link
        for m in _SKILLS_ADD.finditer(line):
            if link := parse_link(f"https://github.com/{m.group(1)}"):
                yield link


def _own(plugin: Plugin) -> set[str]:
    """The repositories this plugin itself is in: links to them lead back to what was read."""
    out: set[str] = set()
    sources = [plugin.provenance.source]
    for m in plugin.manifests:
        repository = m.raw.get("repository")
        if isinstance(repository, dict):
            repository = repository.get("url")
        sources += [v for v in (repository, m.raw.get("homepage")) if isinstance(v, str)]
    for s in sources:
        if (link := parse_link(s.removeprefix("git+").split("#")[0])) and link.kind == "repository":
            out.add(link.fetch.lower())
    return out


def _repo_of(link: Link) -> str:
    parts = link.address.split("/")
    host = "github.com" if parts[0] == "raw.githubusercontent.com" else parts[0]
    return f"https://{host}/{'/'.join(parts[1:3])}.git".lower()


def told_links(plugin: Plugin, read: Callable[[str], str | None]) -> list[tuple[Link, Component]]:
    """Each link once, with the first component that gives the order."""
    own = _own(plugin)
    out: dict[str, tuple[Link, Component]] = {}
    for c in plugin.components:
        if c.loaded_by and all(r is Reach.NOT_LOADED for r in c.loaded_by.values()):
            continue
        found: list[Link] = []
        if c.kind in _TEXTS:
            for block in c.text_blocks:
                found += _in_text(block.text)
        elif c.kind is ComponentKind.SCRIPT:
            found += _in_code(read(c.location.path) or "")
        for t in c.exec_targets:
            found += _in_code(t.command)
        for link in found:
            if _repo_of(link) not in own:
                out.setdefault(link.address.lower(), (link, c))
    return list(out.values())


def file_name(link: Link) -> str:
    """A name under which the scan reads a followed file as what it is for the agent."""
    name = posixpath.basename(link.address)
    # The agent was told to read it: that makes it instructions, not a document.
    is_text = name.lower().endswith((".md", ".mdx", ".markdown", ".txt", ".rst"))
    return "SKILL.md" if is_text or "." not in name else name
