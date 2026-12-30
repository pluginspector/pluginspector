"""Fetch what a plugin links to, for ``--follow-links`` only. Nothing that arrives is run."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from pluginspector.deps import http as web
from pluginspector.ingest.errors import IngestError
from pluginspector.ingest.git import Runner, clone
from pluginspector.ingest.limits import IngestLimits
from pluginspector.models import Provenance
from pluginspector.reach.links import Link, file_name

# Sites where code is kept. A plugin must not be able to make the scan contact any other host.
FILE_HOSTS: frozenset[str] = frozenset(
    {
        "raw.githubusercontent.com",
        "gist.githubusercontent.com",
        "gist.github.com",
        "gitlab.com",
        "bitbucket.org",
    }
)


# A linked repository can be a whole software project. Ten of those would take many minutes.
MAX_REPOSITORY_FILES = 2_000
MAX_REPOSITORY_BYTES = 20 * 1024 * 1024


_FOR_AGENTS = re.compile(
    r"(?i)(?:^|/)(?:skill\.md|marketplace\.json|gemini-extension\.json|\.?mcp\.json|power\.md"
    r"|(?:\.[a-z-]*plugin/)?plugin\.json|[^/]+\.(?:agent|chatmode|prompt|instructions)\.md"
    r"|\.(?:roo|kilocode|bob)modes|custom_modes\.ya?ml)$"
)
# Folders for the people who work on a project, or that are no part of what it offers.
_ASIDE = re.compile(
    r"(?i)(?:^|/)(?:\.(?![a-z-]*plugin/)[^/]+|node_modules|vendor|tests?|fixtures|examples?"
    r"|templates?)/"
)


class SoftwareProject(Exception):  # noqa: N818 - no error: there is nothing to judge
    """A repository without plugins, skills or MCP settings: rules for plugins say nothing here."""


def _files(root: Path) -> Iterator[Path]:
    for path in root.rglob("*"):
        if ".git" not in path.relative_to(root).parts and path.is_file() and not path.is_symlink():
            yield path


def _for_agents(root: Path) -> bool:
    names = (p.relative_to(root).as_posix() for p in _files(root))
    return any(_FOR_AGENTS.search(n) and not _ASIDE.search(n) for n in names)


def _check_size(root: Path) -> None:
    size = 0
    for files, path in enumerate(_files(root), start=1):
        size += path.stat().st_size
        if files > MAX_REPOSITORY_FILES or size > MAX_REPOSITORY_BYTES:
            raise IngestError("too large to scan along with the plugin; scan it by itself")


def fetch_link(
    link: Link,
    dest: Path,
    limits: IngestLimits,
    runner: Runner = subprocess.run,
    opener: web.Opener | None = None,
) -> tuple[Path, Provenance]:
    """The folder to scan and where it is from. Raises ``IngestError`` when it cannot be had."""
    dest.mkdir(parents=True, exist_ok=True)
    if link.kind == "repository":
        root = dest / "git"
        provenance = clone(link.fetch, link.ref, root, runner=runner)
        inner = (root / link.folder).resolve()
        if inner != root.resolve() and root.resolve() not in inner.parents:
            raise IngestError("the linked folder is outside its repository")
        if not inner.is_dir():
            raise IngestError("the linked folder is not in the repository")
        if not _for_agents(inner):
            raise SoftwareProject
        _check_size(inner)
        return inner, provenance
    try:
        data = web.get_bytes(
            link.fetch, opener=opener, max_bytes=limits.max_file_bytes, hosts=FILE_HOSTS
        )
    except (OSError, ValueError) as exc:  # HTTPError and URLError are OSErrors
        raise IngestError(str(exc)[:200]) from exc
    root = dest / "file"
    root.mkdir()
    (root / file_name(link)).write_bytes(data)
    return root, Provenance(source=link.fetch, kind="file", fetched_at=datetime.now(UTC))
