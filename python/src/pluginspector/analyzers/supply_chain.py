"""SU: supply-chain risk in a plugin's dependencies (typosquats, sources, registries, scripts)."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from functools import cache

from pluginspector._paths import shared_dir
from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.deps.age import NEW_DAYS, told_to_install
from pluginspector.deps.collect import Collected, collect
from pluginspector.deps.npm import install_scripts
from pluginspector.deps.python import normalize_pypi
from pluginspector.models import Dependency, Finding, Location, Plugin, Severity
from pluginspector.utils.similarity import damerau_levenshtein, skeleton

MIN_NAME = 5
_PROJECT_FILES = {"package.json", "pyproject.toml", "requirements.txt"}
MAX_SU8_PER_PACKAGE = 20
# Install scripts run when someone runs `npm install` in the plugin, which clients do not do
# when they install it: a hygiene note, weighted so it cannot decide a verdict on its own.
INSTALL_TIME_CONFIDENCE = 0.4
LEAD_CONFIDENCE = 0.5
_FETCH_OR_EVAL = re.compile(
    r"\b(curl|wget|iwr|invoke-webrequest|invoke-expression|iex|certutil|bitsadmin)\b"
    r"|https?://|\beval\b|base64",
    re.I,
)
# In a script file an install hook runs: real download or eval calls, not any URL (licences).
_CODE_FETCH_OR_EVAL = re.compile(
    r"\b(?:fetch|https?\.(?:get|request)|axios(?:\.\w+)?|got|urlopen|requests\.(?:get|post)"
    r"|Invoke-WebRequest|Invoke-RestMethod)\s*\(|\b(?:curl|wget)\s+\S|\beval\s*\("
    r"|\bnew\s+Function\s*\(|\bvm\.runIn\w*\(|\bexec(?:Sync)?\s*\(\s*\S*(?:curl|wget)"
)
_BUILD_STEPS = re.compile(
    r"^\s*(?:npm run \S+|yarn (?:run )?\S+|pnpm (?:run )?\S+|tsc\b.*|husky\b.*|node-gyp\b.*"
    r"|prebuild-install\b.*|patch-package\b.*|ngcc\b.*|electron-builder install-app-deps)\s*$"
)


_RUNNERS = {"node", "sh", "bash", "python", "python3", "deno", "bun"}


def _script_file(manifest: str, command: str) -> str | None:
    """The local file an install script runs (``node lib/setup.js``), relative to the plugin."""
    words = command.split()
    if len(words) < 2 or words[0] not in _RUNNERS or words[1].startswith("-"):
        return None
    target = posixpath.normpath(posixpath.join(posixpath.dirname(manifest), words[1]))
    return None if target.startswith("..") or posixpath.isabs(target) else target


def dependencies_of(plugin: Plugin, ctx: AnalysisContext) -> Collected:
    """The plugin's dependencies: collected by the scan, or here on first use."""
    if ctx.dependencies is None:
        ctx.dependencies = collect(plugin, ctx.read_text)
    return ctx.dependencies


def _norm(ecosystem: str, name: str) -> str:
    return normalize_pypi(name) if ecosystem == "PyPI" else name.lower()


@cache
def _top(ecosystem: str) -> tuple[frozenset[str], dict[str, list[str]]]:
    """Protected names and a one-deletion index of their skeletons."""
    filename = "top_npm.txt" if ecosystem == "npm" else "top_pypi.txt"
    lines = (shared_dir() / "data" / filename).read_text(encoding="utf-8").splitlines()
    names = [ln.strip() for ln in lines if ln.strip() and not ln.startswith("#")]
    if ecosystem == "npm":
        known = (shared_dir() / "data" / "known_mcp_servers.txt").read_text(encoding="utf-8")
        for line in known.splitlines():
            if line and not line.startswith("#") and "\t" in line:
                names += [p for p in line.split("\t", 1)[1].split(",") if p.startswith("@")]
    protected = frozenset(_norm(ecosystem, n) for n in names)
    index: dict[str, list[str]] = {}
    for name in protected:
        for key in _deletes(skeleton(name)):
            index.setdefault(key, []).append(name)
    return protected, index


def _deletes(s: str) -> set[str]:
    return {s} | {s[:i] + s[i + 1 :] for i in range(len(s))}


def _neighbours(a: str, b: str) -> bool:
    """`react` and `react-dom`: one name extends the other at a separator."""
    short, long = sorted((a, b), key=len)
    if not long.startswith(short) and not long.endswith(short):
        return False
    rest = long[len(short) :] if long.startswith(short) else long[: -len(short)]
    return rest[:1] in "-_./" or rest[-1:] in "-_./"


def typosquat_target(ecosystem: str, name: str) -> str | None:
    """The popular package ``name`` imitates (one edit or look-alike characters), if any."""
    norm = _norm(ecosystem, name)
    if len(norm.rpartition("/")[2]) < MIN_NAME:
        return None
    protected, index = _top(ecosystem)
    if norm in protected:
        return None
    sk = skeleton(norm)
    candidates = {c for key in _deletes(sk) for c in index.get(key, [])}
    for cand in sorted(candidates):
        if _neighbours(norm, cand):
            continue
        if skeleton(cand) == sk or damerau_levenshtein(sk, skeleton(cand)) <= 1:
            return cand
    return None


class SupplyChainAnalyzer:
    name = "supply_chain"
    rule_ids: tuple[str, ...] = ("SU1", "SU2", "SU3", "SU4", "SU5", "SU6", "SU7", "SU8", "SU14")

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        deps = dependencies_of(plugin, ctx)
        ctx.issues.extend(i for i in deps.issues if i not in ctx.issues)
        yield from self._su1(deps, ctx)
        yield from self._su2_su3(deps, ctx)
        yield from self._su4(deps, ctx)
        yield from self._su5(deps, ctx)
        yield from self._su6(deps, ctx)
        yield from self._su7(deps, ctx)
        yield from self._su8(deps, ctx)
        yield from self._su14([*deps.dependencies, *told_to_install(plugin)], ctx)

    def _su14(self, deps: list[Dependency], ctx: AnalysisContext) -> Iterator[Finding]:
        """Packages nobody has had time to look at, and names anyone can still take."""
        now = datetime.now(UTC)
        seen: set[tuple[str, str]] = set()
        for d in deps:
            key = (d.ecosystem, d.name)
            age = ctx.ages.get(key)
            if age is None or key in seen:
                continue
            seen.add(key)
            days = age.days(now)
            if days is not None and days >= NEW_DAYS:
                continue
            manifest = posixpath.basename(d.declared_in) in _PROJECT_FILES
            if days is None:
                message = f"{d.ecosystem} package {d.name} is not on the public registry"
                # A private package in a project file looks the same from here.
                severity = Severity.MEDIUM if manifest or d.name.startswith("@") else None
            else:
                message = f"{d.ecosystem} package {d.name} was first published {days} days ago"
                severity = Severity.MEDIUM
            yield make_finding(
                ctx.rules["SU14"],
                message=message,
                component=None,
                location=Location(path=d.declared_in),
                evidence=d.name,
                severity=severity,
                confidence=0.8,
            )

    def _su8(self, deps: Collected, ctx: AnalysisContext) -> Iterator[Finding]:
        """What the code, secrets and signature rules found inside each dependency package."""
        done: set[str] = set()
        ordered = sorted(deps.dependencies, key=lambda d: d.declared_in not in deps.lockfiles)
        for d in ordered:
            inner = ctx.inspected.get(d.key)
            if not inner or d.key in done:
                continue
            done.add(d.key)
            ranked = sorted(inner, key=lambda f: (-f.severity.rank, f.rule_id))
            for f in ranked[:MAX_SU8_PER_PACKAGE]:
                where = f.location.path if f.location else ""
                # A signature match is malware tooling wherever it sits. The code rules were
                # tuned on plugins, not libraries: in dependency code they are leads to review.
                signature = f.rule_id == "SG1"
                yield make_finding(
                    ctx.rules["SU8"],
                    message=f"{d.name}@{d.version}: {f.rule_id} {f.message}",
                    component=None,
                    location=Location(path=d.declared_in),
                    evidence=f"{where}: {f.evidence or ''}",
                    severity=f.severity if signature else Severity.LOW,
                    confidence=1.0 if signature else LEAD_CONFIDENCE,
                )

    def _su1(self, deps: Collected, ctx: AnalysisContext) -> Iterator[Finding]:
        """One finding per vulnerable package and advisory, at the lockfile when there is one."""
        seen: set[tuple[str, str]] = set()
        ordered = sorted(deps.dependencies, key=lambda d: d.declared_in not in deps.lockfiles)
        for d in ordered:
            for v in ctx.vulnerabilities.get(d.key, []):
                if (d.key, v.id) in seen:
                    continue
                seen.add((d.key, v.id))
                fixed = f"fixed in {', '.join(v.fixed)}" if v.fixed else "no fixed version yet"
                summary = f" ({v.summary})" if v.summary else ""
                # A development dependency builds or tests the plugin; it does not run for
                # someone who installs it.
                dev = "; a development dependency (build and test only)" if d.dev else ""
                yield make_finding(
                    ctx.rules["SU1"],
                    message=f"{d.name}@{d.version} has {v.id}{summary}; {fixed}{dev}",
                    component=None,
                    location=Location(path=d.declared_in),
                    evidence=f"{d.name}@{d.version} {v.id}",
                    severity=Severity.LOW if d.dev else v.severity,
                    confidence=LEAD_CONFIDENCE if d.dev else 1.0,
                )

    def _su2_su3(self, deps: Collected, ctx: AnalysisContext) -> Iterator[Finding]:
        flagged: set[tuple[str, str, str]] = set()
        for d in deps.dependencies:
            loc = Location(path=d.declared_in)
            # Only the plugin author picks direct dependencies; transitive names are upstream's.
            if d.source == "registry" and d.direct:
                target = typosquat_target(d.ecosystem, d.name)
                if target and (d.name, target, d.declared_in) not in flagged:
                    flagged.add((d.name, target, d.declared_in))
                    yield make_finding(
                        ctx.rules["SU2"],
                        message=f"{d.ecosystem} package {d.name} looks like the popular "
                        f"package {target}",
                        component=None,
                        location=loc,
                        evidence=d.name,
                    )
            elif d.source in ("git", "url"):
                yield make_finding(
                    ctx.rules["SU3"],
                    message=f"{d.name} is installed from {d.source} ({d.location}), "
                    "not from the package registry",
                    component=None,
                    location=loc,
                    evidence=d.location,
                )

    def _su4(self, deps: Collected, ctx: AnalysisContext) -> Iterator[Finding]:
        for o in deps.overrides:
            scoped = o.setting.startswith("@")
            if o.extra:
                message = (
                    f"{o.declared_in} adds the extra index {o.url}: packages can be taken from "
                    "it instead of the public index (dependency confusion)"
                )
            else:
                what = f"{o.setting} " if scoped else ""
                message = f"{o.declared_in} sends {what}{o.ecosystem} installs to {o.url}"
            yield make_finding(
                ctx.rules["SU4"],
                message=message,
                component=None,
                location=Location(path=o.declared_in),
                evidence=f"{o.setting}={o.url}",
                severity=Severity.MEDIUM if o.extra or scoped else None,
            )

    def _su5(self, deps: Collected, ctx: AnalysisContext) -> Iterator[Finding]:
        for path in sorted(deps.manifests):
            if posixpath.basename(path) != "package.json":
                continue
            text = ctx.read_text(path) or ""
            for hook, command in install_scripts(text).items():
                ran = _script_file(path, command)
                ran_text = ctx.read_text(ran) if ran else None
                message = f"npm runs the {hook} script when this package is installed"
                if _FETCH_OR_EVAL.search(command):
                    severity = Severity.HIGH
                elif ran and ran_text and _CODE_FETCH_OR_EVAL.search(ran_text):
                    severity = Severity.HIGH
                    message += f"; it runs {ran}, which downloads or evaluates code"
                elif _BUILD_STEPS.match(command):
                    severity = Severity.LOW
                else:
                    severity = Severity.MEDIUM
                yield make_finding(
                    ctx.rules["SU5"],
                    confidence=1.0 if severity == Severity.HIGH else INSTALL_TIME_CONFIDENCE,
                    message=message,
                    component=None,
                    location=Location(path=path),
                    evidence=f"{hook}: {command}",
                    severity=severity,
                )

    def _su6(self, deps: Collected, ctx: AnalysisContext) -> Iterator[Finding]:
        by_lock: dict[str, list[str]] = {}
        for d in deps.dependencies:
            if d.install_script and d.declared_in in deps.lockfiles:
                by_lock.setdefault(d.declared_in, []).append(f"{d.name}@{d.version}")
        for lock, names in sorted(by_lock.items()):
            shown = ", ".join(sorted(names)[:10]) + (" …" if len(names) > 10 else "")
            yield make_finding(
                ctx.rules["SU6"],
                confidence=INSTALL_TIME_CONFIDENCE,
                message=f"{len(names)} locked dependencies run install scripts: {shown}",
                component=None,
                location=Location(path=lock),
                evidence=shown,
            )

    def _su7(self, deps: Collected, ctx: AnalysisContext) -> Iterator[Finding]:
        lock_dirs = {posixpath.dirname(p) for p in deps.lockfiles}
        for path in sorted(deps.manifests):
            if posixpath.dirname(path) in lock_dirs:
                continue
            ranged = [
                d
                for d in deps.dependencies
                if d.declared_in == path and d.source == "registry" and d.version is None
            ]
            if ranged:
                names = ", ".join(sorted({d.name for d in ranged})[:10])
                yield make_finding(
                    ctx.rules["SU7"],
                    message=f"{path} allows version ranges and has no lockfile next to it: "
                    f"each install can pick different versions ({names})",
                    component=None,
                    location=Location(path=path),
                    evidence=names,
                )
