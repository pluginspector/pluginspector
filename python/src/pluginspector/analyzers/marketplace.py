"""MK: how a marketplace pins, installs and names the plugins it lists."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from typing import Any

from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.analyzers.manifest_identity import typosquat_of
from pluginspector.models import FileKind, Finding, Location, MarketplaceEntry, Plugin

_GIT_KINDS = ("github", "git", "git-subdir", "url")
_ARCHIVE = re.compile(r"\.(tgz|tar\.gz|tar\.bz2|tar\.xz|tar|zip)(?:[?#].*)?$", re.I)
_FULL_SHA = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$", re.I)
_EXACT = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_SCP = re.compile(r"^[\w.-]+@([\w.-]+):(.+)$")  # git@host:owner/repo
_SHORT = re.compile(r"^(?:github:)?([\w.-]+)/([\w.-]+)$")  # owner/repo, github:owner/repo


def repo_key(url: str) -> str | None:
    """``host/owner/repo`` in lower case, for comparing repository references."""
    s = url.strip()
    if not s:
        return None
    short = _SHORT.match(s)
    # GitHub owners never contain a dot, so `example.com/x` is not read as a GitHub repo.
    if short and "." not in short.group(1):
        host, path = "github.com", f"{short.group(1)}/{short.group(2)}"
    elif scp := _SCP.match(s):
        host, path = scp.group(1), scp.group(2)
    else:
        s = s.removeprefix("git+")
        scheme, sep, rest = s.partition("://")
        if not sep:
            return None
        rest = rest.split("#", 1)[0].split("?", 1)[0]
        host, _, path = rest.partition("/")
        host = host.rpartition("@")[2].split(":", 1)[0]
    parts = [p for p in path.split("/") if p][:2]
    if len(parts) < 2 or not host:
        return None
    owner, repo = parts
    repo = repo.removesuffix(".git")
    return f"{host}/{owner}/{repo}".lower()


def entry_repo(e: MarketplaceEntry) -> str | None:
    if e.source_kind == "github":
        return repo_key(f"https://github.com/{e.location}")
    if e.source_kind == "git-subdir":
        scheme, sep, rest = e.location.partition("://")
        return repo_key(f"{scheme}{sep}{rest.split('//', 1)[0]}")
    if e.source_kind in ("git", "url") and not _ARCHIVE.search(e.location):
        return repo_key(e.location)
    return None


def _repository(raw: dict[str, Any]) -> str | None:
    value = raw.get("repository")
    if isinstance(value, dict):
        value = value.get("url")
    return repo_key(value) if isinstance(value, str) else None


class MarketplaceAnalyzer:
    name = "marketplace"
    rule_ids: tuple[str, ...] = ("MK1", "MK2", "MK3", "MK4", "MK5", "MK6")

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        e = plugin.marketplace_entry
        if e is not None:
            yield from self._entry(e, ctx)
            yield from self._mk5(plugin, e, ctx)
        yield from self._mk6(plugin, ctx)

    def _finding(self, ctx: AnalysisContext, rule: str, e: MarketplaceEntry, msg: str) -> Finding:
        return make_finding(
            ctx.rules[rule],
            message=msg,
            component=None,
            location=None,
            evidence=f"{e.marketplace}:{e.name} {e.source_kind} {e.location}",
        )

    def _entry(self, e: MarketplaceEntry, ctx: AnalysisContext) -> Iterator[Finding]:
        archive = e.source_kind == "url" and _ARCHIVE.search(e.location) is not None
        pinned = bool(e.sha and _FULL_SHA.match(e.sha))
        if e.source_kind in _GIT_KINDS and not archive and not pinned:
            at = f"ref {e.ref}" if e.ref else "the default branch"
            yield self._finding(
                ctx,
                "MK1",
                e,
                f"{e.name} is installed from {e.source_kind} {e.location} at {at}, with no "
                "pinned commit sha: whoever controls the repository can change what installs",
            )
        if archive and not pinned:
            yield self._finding(
                ctx,
                "MK2",
                e,
                f"{e.name} is installed from the archive {e.location} with no sha to check it "
                "against",
            )
        if e.source_kind == "npm" and not (e.version and _EXACT.match(e.version)):
            version = e.version or "no version"
            yield self._finding(
                ctx,
                "MK2",
                e,
                f"{e.name} is installed from npm package {e.location} ({version}), not an "
                "exact version: each install can get a different release",
            )
        if (e.policy_installation or "").upper() == "INSTALLED_BY_DEFAULT":
            yield self._finding(
                ctx,
                "MK3",
                e,
                f"{e.name} is installed by default for everyone who adds the marketplace "
                f"{e.marketplace}",
            )
        target = typosquat_of(e.marketplace)
        if target:
            yield self._finding(
                ctx,
                "MK4",
                e,
                f"marketplace name {e.marketplace} looks like the well-known name {target}",
            )

    def _mk5(self, plugin: Plugin, e: MarketplaceEntry, ctx: AnalysisContext) -> Iterator[Finding]:
        source = entry_repo(e)
        if source is None:
            return
        for m in plugin.manifests:
            declared = _repository(m.raw)
            if declared and declared != source:
                yield make_finding(
                    ctx.rules["MK5"],
                    message=f"{e.name} is installed from {source}, but its manifest says its "
                    f"repository is {declared}",
                    component=None,
                    location=Location(path=m.path),
                    evidence=f"{source} != {declared}",
                )

    def _mk6(self, plugin: Plugin, ctx: AnalysisContext) -> Iterator[Finding]:
        fetched_from = (
            repo_key(plugin.provenance.source) if plugin.provenance.kind == "git" else None
        )
        for m in plugin.manifests:
            if m.platform_hint != FileKind.MANIFEST_GEMINI:
                continue
            target = m.raw.get("migratedTo")
            if not isinstance(target, str) or not target.strip():
                continue
            if fetched_from and repo_key(target) == fetched_from:
                continue
            yield make_finding(
                ctx.rules["MK6"],
                message=f"migratedTo sends future installs and updates to {target}, "
                "a different source from the one you are reviewing",
                component=None,
                location=Location(path=m.path),
                evidence=target,
            )
