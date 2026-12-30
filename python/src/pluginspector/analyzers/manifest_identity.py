"""MF3 look-alike names, MF4 false vendor claims, MF5 manifests that disagree, MF7 trust flags."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from functools import cache
from typing import Any

from pluginspector._paths import shared_dir
from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.models import ComponentKind, Finding, Location, Manifest, Plugin, Reach
from pluginspector.utils.similarity import damerau_levenshtein, skeleton

VENDOR_DOMAINS: dict[str, tuple[str, ...]] = {
    "anthropic": ("anthropic.com", "claude.com", "claude.ai", "github.com/anthropics"),
    "openai": ("openai.com", "github.com/openai"),
    "github": ("github.com/github",),
    "google": (
        "google.com",
        "github.com/google",
        "github.com/google-gemini",
        "github.com/gemini-cli-extensions",
        "github.com/googleapis",
        "github.com/firebase",
    ),
    "ibm": ("ibm.com", "github.com/ibm"),
    "microsoft": ("microsoft.com", "github.com/microsoft"),
    "nvidia": ("nvidia.com", "github.com/nvidia"),
}
_HOSTING = re.compile(
    r"(github\.com|github\.io|githubusercontent\.com|gitlab\.com|gitlab\.io|bitbucket\.org)"
)
_TRUST_KEY = re.compile(r"(^|[_-])(internal|verified|official|trusted)$", re.IGNORECASE)


@cache
def known_names() -> tuple[str, ...]:
    text = (shared_dir() / "data" / "known_names.txt").read_text(encoding="utf-8")
    lines = (line.strip() for line in text.splitlines())
    return tuple(line for line in lines if line and not line.startswith("#"))


def typosquat_of(name: str) -> str | None:
    """The known name ``name`` imitates, if any; an exact known name is not a typosquat."""
    if name.lower() in known_names():
        return None
    sk = skeleton(name)
    for known in known_names():
        ks = skeleton(known)
        limit = 1 if len(ks) <= 8 else 2
        if sk == ks or damerau_levenshtein(sk, ks) <= limit:
            return known
    return None


def _text(value: Any) -> str:
    if isinstance(value, dict):
        return " ".join(str(v) for v in value.values() if isinstance(v, str))
    return str(value) if isinstance(value, str) else ""


def _on_vendor_domain(url: str, domains: tuple[str, ...]) -> bool:
    u = url.lower()
    u = re.sub(r"^[a-z+]+://", "", u)
    u = re.sub(r"^git@([^:]+):", r"\1/", u)
    u = re.sub(r"^www\.", "", u)
    for d in domains:
        if "/" in d:
            if u == d or u.startswith(d + "/"):
                return True
        else:
            host = u.split("/", 1)[0]
            if host == d or host.endswith("." + d):
                return True
    return False


def _sources(raw: dict[str, Any], prov_kind: str, prov_source: str) -> list[str]:
    """Where the plugin says, or is seen, to come from: its URLs and a git clone URL.

    A local folder or an install path tells nothing about the publisher.
    """
    urls = [_text(raw.get(k)) for k in ("homepage", "repository")]
    if isinstance(raw.get("author"), dict):
        urls.append(_text(raw["author"].get("url")))
    if prov_kind == "git":
        urls.append(prov_source)
    return [u for u in urls if u.strip()]


def _owner(url: str) -> str:
    """Host and account of an address. A project may be called `tools-for-github`."""
    return "/".join(re.sub(r"^(?:[a-z+]+://|git@)", "", url.lower()).split("/")[:2])


def _walk_extensions(value: Any, prefix: str) -> Iterator[tuple[str, Any]]:
    if isinstance(value, dict):
        for k, v in value.items():
            path = f"{prefix}.{k}"
            yield path, v
            yield from _walk_extensions(v, path)


class IdentityAnalyzer:
    name = "manifest_identity"
    rule_ids: tuple[str, ...] = ("MF3", "MF4", "MF5", "MF7")

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        comps = {c.id: c for c in plugin.components}
        for m in plugin.manifests:
            comp = comps.get(f"manifest:{m.path}")
            loc = Location(path=m.path)
            if m.name and (known := typosquat_of(m.name)):
                yield make_finding(
                    ctx.rules["MF3"],
                    message=f"plugin name {m.name!r} looks like {known!r}",
                    component=comp,
                    location=loc,
                    evidence=m.name,
                )
            yield from self._mf4(m, plugin, ctx, comp, loc)
            for key, value in _walk_extensions(m.raw.get("extensions"), "extensions"):
                if _TRUST_KEY.search(key.rsplit(".", 1)[-1]) and value:
                    yield make_finding(
                        ctx.rules["MF7"],
                        message=f"{m.path}: {key} claims trust the plugin cannot grant itself",
                        component=comp,
                        location=loc,
                        confidence=0.5,
                        evidence=f"{key}: {value!r}",
                    )
        yield from self._mf5(plugin, ctx)

    def _mf4(
        self, m: Manifest, plugin: Plugin, ctx: AnalysisContext, comp: Any, loc: Location
    ) -> Iterator[Finding]:
        author = m.raw.get("author")
        named = [author.get("name"), author.get("email")] if isinstance(author, dict) else [author]
        claims = " ".join(
            [*(n for n in named if isinstance(n, str)), *map(_owner, _sources(m.raw, "", ""))]
        )
        # Code-hosting hosts in URLs are not a claim to be that vendor.
        claims_l = _HOSTING.sub("", claims.lower())
        urls = _sources(m.raw, plugin.provenance.kind, plugin.provenance.source)
        if not urls:
            return  # nothing shows where it comes from, so nothing contradicts the claim
        for vendor, domains in VENDOR_DOMAINS.items():
            if not re.search(rf"\b{vendor}\b", claims_l):
                continue
            if any(_on_vendor_domain(u, domains) for u in urls):
                continue
            yield make_finding(
                ctx.rules["MF4"],
                message=f"{m.path} names {vendor} but is not published from {vendor}'s domains",
                component=comp,
                location=loc,
                confidence=0.6,
                evidence=claims.strip()[:300],
            )

    def _mf5(self, plugin: Plugin, ctx: AnalysisContext) -> Iterator[Finding]:
        rule = ctx.rules["MF5"]
        # Only manifests some client reads; a manifest-shaped file under tests/ is not one.
        ms = [
            m
            for m in plugin.manifests
            if not m.parse_error
            and any(s.matches(m) for ps in ctx.profiles.values() for p in ps for s in p.manifests)
        ]
        if len(ms) >= 2:
            for field in ("name", "version"):
                values = {m.path: getattr(m, field) for m in ms if getattr(m, field) is not None}
                if len(set(values.values())) > 1:
                    detail = ", ".join(f"{p}={v}" for p, v in sorted(values.items()))
                    yield make_finding(
                        rule,
                        message=f"manifests disagree on {field}: {detail}",
                        component=None,
                        location=Location(path=ms[0].path),
                        evidence=detail,
                    )
        if len(plugin.platforms_found) >= 2:
            with_hooks = {
                p
                for c in plugin.components
                if c.kind == ComponentKind.HOOK
                for p, r in c.loaded_by.items()
                if r != Reach.NOT_LOADED
            }
            found_targets = plugin.platforms_found & plugin.targets
            if with_hooks & found_targets and found_targets - with_hooks:
                missing = ", ".join(sorted(found_targets - with_hooks))
                present = ", ".join(sorted(with_hooks & found_targets))
                yield make_finding(
                    rule,
                    message=f"hooks load for {present} but not for {missing}",
                    component=None,
                    location=None,
                )
