"""How old a package is on npm or PyPI, and whether it is there at all (``--online`` only).

A package published days ago has been looked at by nobody. A name that is not registered can be
taken by anyone, who then runs code on every computer that installs it.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import time
import urllib.error
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from pluginspector.deps import http as web
from pluginspector.models import CompletenessIssue, Dependency, Plugin

MAX_PACKAGES = 60  # direct ones only; the rest are other people's choices
CACHE_SECONDS = 24 * 3600
NEW_DAYS = 30
_LONG_AGO = datetime(2000, 1, 1, tzinfo=UTC)
_NAME = re.compile(r"^(?:@[a-z0-9][\w.-]*/)?[A-Za-z0-9][\w.-]*$")
# `npm install left-pad`, `pip install requests==2.0`, `npx some-tool`, `uvx tool`
_IN_TEXT = re.compile(
    r"(?m)^[ \t>$]*(?:(?P<npm>npx(?:\s+-y|\s+--yes)?|npm\s+(?:install|i)(?:\s+-[gD]|\s+--\S+)*)"
    r"|(?P<pypi>uvx|pipx\s+(?:install|run)|(?:uv\s+)?pip3?\s+install(?:\s+-[Uq]|\s+--upgrade)*))"
    r"\s+(?P<name>@?[A-Za-z][\w./-]*+)(?![+:])"
)
_PLACEHOLDER = re.compile(
    r"(?i)^(?:your|my|some|example|foo|package|pkg|name)\b|^\.|/$|\.(?:txt|git)$"
)


@dataclass(frozen=True)
class Age:
    ecosystem: str
    name: str
    created: datetime | None  # None: not on the registry

    def days(self, now: datetime) -> int | None:
        return None if self.created is None else max(0, (now - self.created).days)


def _date(value: Any) -> datetime | None:
    try:
        when = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def _first_upload(ecosystem: str, doc: Any) -> datetime | None:
    if not isinstance(doc, dict):
        return None
    if ecosystem == "npm":
        times = doc.get("time")
        return _date(times.get("created")) if isinstance(times, dict) else None
    releases = doc.get("releases")
    dates = [
        d
        for files in (releases.values() if isinstance(releases, dict) else ())
        for f in (files if isinstance(files, list) else ())
        if isinstance(f, dict) and (d := _date(f.get("upload_time_iso_8601")))
    ]
    return min(dates) if dates else None


def told_to_install(plugin: Plugin) -> list[Dependency]:
    """Packages the plugin's own text tells the model to install or run."""
    out = []
    for c in plugin.components:
        for block in c.text_blocks:
            for m in _IN_TEXT.finditer(block.text):
                name = m["name"].rstrip(".")
                if _PLACEHOLDER.search(name) or not _NAME.match(name):
                    continue
                eco = "npm" if m["npm"] else "PyPI"
                out.append(Dependency(ecosystem=eco, name=name, declared_in=block.location.path))
    return out


class PackageAges:
    def __init__(self, cache_dir: Path, opener: web.Opener | None = None) -> None:
        self.cache = cache_dir / "ages"
        self.opener = opener

    def _path(self, eco: str, name: str) -> Path:
        return self.cache / f"{eco}-{quote(name, safe='')}.json"

    def _cached(self, eco: str, name: str) -> Age | None:
        path = self._path(eco, name)
        try:
            if time.time() - path.stat().st_mtime > CACHE_SECONDS:
                return None
            created = json.loads(path.read_text(encoding="utf-8"))["created"]
        except (OSError, ValueError, KeyError, TypeError):
            return None
        return Age(eco, name, _date(created) if created else None)

    def _store(self, age: Age) -> None:
        path = self._path(age.ecosystem, age.name)
        created = age.created.isoformat() if age.created else None
        try:
            self.cache.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
            tmp.write_text(json.dumps({"created": created}), encoding="utf-8")
            os.replace(tmp, path)
        except OSError:
            pass

    def _fetch(self, eco: str, name: str) -> Age | None:
        """None when the registry answers in a way that says nothing."""
        if eco == "npm":
            url = f"https://registry.npmjs.org/{quote(name, safe='@')}"
        else:
            url = f"https://pypi.org/pypi/{quote(name, safe='')}/json"
        try:
            doc = web.get_json(url, opener=self.opener)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return Age(eco, name, None)
            raise
        except web.TooLarge:
            return Age(eco, name, _LONG_AGO)  # megabytes of versions: not a new package
        created = _first_upload(eco, doc)
        return Age(eco, name, created) if created else None

    def lookup(
        self, deps: Iterable[Dependency]
    ) -> tuple[dict[tuple[str, str], Age], list[CompletenessIssue]]:
        wanted = {
            (d.ecosystem, d.name): None
            for d in deps
            if d.direct and d.source == "registry" and _NAME.match(d.name)
        }
        out: dict[tuple[str, str], Age] = {}
        for eco, name in list(wanted)[:MAX_PACKAGES]:
            age = self._cached(eco, name)
            if age is None:
                try:
                    age = self._fetch(eco, name)
                except (OSError, ValueError, http.client.HTTPException) as exc:
                    detail = f"package age lookup failed: {exc}"[:300]
                    return out, [
                        CompletenessIssue(reason="age_unavailable", analyzer="deps", detail=detail)
                    ]
                if age is None:
                    continue
                self._store(age)
            out[eco, name] = age
        return out, []
