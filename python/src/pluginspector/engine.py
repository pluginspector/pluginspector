"""Scan a target end to end: ingest, model, analyze, score, report."""

from __future__ import annotations

import hashlib
import multiprocessing
import os
import re
import subprocess
import tempfile
from collections import Counter
from collections.abc import Callable, Collection
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Literal

from pluginspector.analyzers.agents import AgentsAnalyzer
from pluginspector.analyzers.base import Analyzer
from pluginspector.analyzers.behavior import BehaviorAnalyzer
from pluginspector.analyzers.code import CodeAnalyzer
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.analyzers.cross_client import CrossClientAnalyzer
from pluginspector.analyzers.files import FilesAnalyzer
from pluginspector.analyzers.hooks import HooksAnalyzer
from pluginspector.analyzers.manifest import ManifestAnalyzer, escapes
from pluginspector.analyzers.manifest_identity import IdentityAnalyzer
from pluginspector.analyzers.marketplace import MarketplaceAnalyzer
from pluginspector.analyzers.mcp import McpAnalyzer
from pluginspector.analyzers.mcp_tools import McpToolsAnalyzer
from pluginspector.analyzers.prose import ProseAnalyzer
from pluginspector.analyzers.runner import run_analyzers
from pluginspector.analyzers.secrets import SecretsAnalyzer
from pluginspector.analyzers.signatures import SignaturesAnalyzer
from pluginspector.analyzers.supply_chain import SupplyChainAnalyzer
from pluginspector.analyzers.unicode import UnicodeAnalyzer
from pluginspector.code.summaries import summaries_for
from pluginspector.deps.age import PackageAges, told_to_install
from pluginspector.deps.collect import collect
from pluginspector.deps.osv import OfflineOsv, OnlineOsv, OsvSource
from pluginspector.follow import follow
from pluginspector.ingest.errors import IngestError, NoPluginFound
from pluginspector.ingest.git import Runner, clone
from pluginspector.ingest.isolate import limits_payload, run_worker
from pluginspector.ingest.limits import IngestLimits
from pluginspector.ingest.links import fetch_link
from pluginspector.ingest.local import walk_tree
from pluginspector.ingest.packages import PackageRef, download_package, fetch_package
from pluginspector.ingest.registry import load_servers, server_to_tree
from pluginspector.ingest.shared import with_shared_files
from pluginspector.ingest.target import IngestedTarget, ingest_target, list_children
from pluginspector.ir.build import build_plugin
from pluginspector.ir.marketplace import (
    Marketplace,
    entry_manifest,
    expand_marketplace,
    is_root,
    parse_marketplace,
)
from pluginspector.llm.config import LlmOptions
from pluginspector.llm.providers.base import Provider
from pluginspector.llm.stage import LlmStage
from pluginspector.models import (
    AnalysisCompleteness,
    CompletenessIssue,
    Component,
    Dependency,
    DependencyReport,
    Finding,
    FollowedLink,
    LlmReport,
    MarketplaceEntry,
    Platform,
    Plugin,
    PluginReport,
    Provenance,
    Report,
)
from pluginspector.parse.jsonc import loads_jsonc
from pluginspector.reach.links import Link, told_links
from pluginspector.reach.profiles import ENTRY_STANDS_FOR, Profile, load_profiles
from pluginspector.report.build import build_report
from pluginspector.report.redact import redact
from pluginspector.rules.registry import Rule, load_rules
from pluginspector.scoring.card import build_card
from pluginspector.scoring.limits import not_checked
from pluginspector.scoring.reach_adjust import apply_reach
from pluginspector.scoring.score import apply_llm_floor, score

# The client each marketplace file belongs to, for entries that were not fetched.
_MARKETPLACE_PLATFORM = {
    ".claude-plugin/marketplace.json": Platform.CLAUDE,
    ".agents/plugins/marketplace.json": Platform.CODEX,
    ".github/plugin/marketplace.json": Platform.COPILOT,
    ".plugin/marketplace.json": Platform.COPILOT,
    "marketplace.json": Platform.COPILOT,
}
MARKETPLACE_FILES = tuple(_MARKETPLACE_PLATFORM)
_MANIFEST_FILES = (
    ".claude-plugin/plugin.json",
    ".codex-plugin/plugin.json",
    "plugin.json",
    ".plugin/plugin.json",
    ".github/plugin/plugin.json",
    "gemini-extension.json",
)


@dataclass
class ScanOptions:
    platforms: set[Platform] | None = None
    recursive: bool = False
    max_plugins: int = 100
    exclude: tuple[str, ...] = ()
    limits: IngestLimits = field(default_factory=IngestLimits)
    follow_sources: bool = False
    # Fetch and scan what the plugin tells the agent to use (never what a linked file links to
    # beyond MAX_DEPTH steps).
    follow_links: bool = False
    online: bool = False
    osv_db: Path | None = None
    inspect_dependencies: bool = False
    llm: LlmOptions | None = None
    # A stored JSON report or any target: adds the update-risk rules (UP1-UP5, CX5).
    previous: str | None = None
    # Accepted findings, from the path the user gave (never from the scanned plugin).
    baseline: Path | None = None
    # Worker processes for --recursive and marketplaces (static scan only).
    jobs: int = 1


@dataclass(frozen=True)
class WorkItem:
    """One plugin folder to scan; ``label`` names it in error messages."""

    root: Path
    provenance: Provenance
    entry: MarketplaceEntry | None
    label: str
    marketplace_file: str | None = None
    repo: Path | None = None  # the folder that holds this plugin and the ones beside it


def cache_dir() -> Path:
    """``$PLUGINSPECTOR_CACHE_DIR``, else ``$XDG_CACHE_HOME/pluginspector`` or
    ``~/.cache/pluginspector``. Created only when something is cached; failing to create
    it never fails a scan."""
    if override := os.environ.get("PLUGINSPECTOR_CACHE_DIR"):
        return Path(override)
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "pluginspector"


Check = Literal["online", "offline", "skipped"]
MAX_INSPECT = 200


def inspect_candidates(deps: list[Dependency], lockfiles: Collection[str]) -> list[Dependency]:
    """Pinned registry dependencies, one per package version, lockfile entries first."""
    pinned = [d for d in deps if d.version and d.source == "registry"]
    pinned.sort(key=lambda d: d.declared_in not in lockfiles)
    first: dict[str, Dependency] = {}
    for d in pinned:
        first.setdefault(d.key, d)
    return list(first.values())


def _summarize(key: str, inner: list[CompletenessIssue]) -> list[CompletenessIssue]:
    """One issue per dependency for the files inside it that were not fully analyzed."""
    if not inner:
        return []
    reasons = Counter(i.reason for i in inner)
    files = len({i.path for i in inner})
    detail = (
        f"{files} file{'s' if files != 1 else ''} not fully analyzed ("
        + ", ".join(f"{r}: {n}" for r, n in reasons.most_common())
        + ")"
    )
    return [
        CompletenessIssue(
            reason="dependency_partly_analyzed", path=key, analyzer="inspect", detail=detail
        )
    ]


def osv_source(options: ScanOptions) -> tuple[OsvSource | None, Check]:
    """Where advisories come from: an offline snapshot wins over OSV.dev; neither by default."""
    if options.osv_db is not None:
        return OfflineOsv(options.osv_db), "offline"
    if options.online or options.inspect_dependencies:
        return OnlineOsv(cache_dir()), "online"
    return None, "skipped"


def analyzers() -> list[Analyzer]:
    return [
        ManifestAnalyzer(),
        IdentityAnalyzer(),
        CrossClientAnalyzer(),
        ProseAnalyzer(),
        UnicodeAnalyzer(),
        CodeAnalyzer(),
        BehaviorAnalyzer(),
        SecretsAnalyzer(),
        HooksAnalyzer(),
        McpAnalyzer(),
        McpToolsAnalyzer(),
        AgentsAnalyzer(),
        SupplyChainAnalyzer(),
        SignaturesAnalyzer(),
        FilesAnalyzer(),
        MarketplaceAnalyzer(),
    ]


def _reader(root: Path, limit: int) -> Callable[[str], str | None]:
    root_abs = root.resolve()

    def read_text(rel: str) -> str | None:
        p = root_abs / rel
        try:
            if p.is_symlink() or not p.is_file() or root_abs not in p.resolve().parents:
                return None
            if p.stat().st_size > limit:
                return None
            return p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    return read_text


class _Scanner:
    def __init__(
        self,
        options: ScanOptions,
        runner: Runner = subprocess.run,
        *,
        llm_provider: Provider | None = None,
    ) -> None:
        self.options = options
        self.runner = runner
        self.profiles: dict[Platform, list[Profile]] = load_profiles()
        self.rules: dict[str, Rule] = load_rules()
        self.osv, self.check = osv_source(options)
        asked = options.online or options.inspect_dependencies
        self.ages = PackageAges(cache_dir()) if asked else None
        # One stage per scan: the LLM budget is shared by every plugin.
        self.llm = LlmStage(options.llm, provider=llm_provider) if options.llm else None

    def check_dependencies(
        self, plugin: Plugin, ctx: AnalysisContext
    ) -> tuple[DependencyReport | None, list[CompletenessIssue]]:
        """Collect the plugin's dependencies and look their advisories up, when asked to."""
        ctx.dependencies = collect(plugin, ctx.read_text)
        deps = ctx.dependencies.dependencies
        issues: list[CompletenessIssue] = []
        if self.ages is not None:
            ctx.ages, issues = self.ages.lookup([*deps, *told_to_install(plugin)])
        if not deps:
            return None, issues
        if self.osv is not None:
            ctx.vulnerabilities, osv_issues = self.osv.lookup(deps)
            issues += osv_issues
        report = DependencyReport(
            check=self.check, dependencies=deps, vulnerabilities=ctx.vulnerabilities
        )
        if self.options.inspect_dependencies:
            issues += self.inspect(ctx, report)
        return report, issues

    def inspect(self, ctx: AnalysisContext, report: DependencyReport) -> list[CompletenessIssue]:
        """Download the pinned dependencies, then analyze their code in the isolated worker."""
        assert ctx.dependencies is not None
        picked = inspect_candidates(ctx.dependencies.dependencies, ctx.dependencies.lockfiles)
        issues: list[CompletenessIssue] = []
        if len(picked) > MAX_INSPECT:
            issues.append(
                CompletenessIssue(
                    reason="inspect_limit",
                    analyzer="inspect",
                    detail=f"only the first {MAX_INSPECT} of {len(picked)} dependencies inspected",
                )
            )
            picked = picked[:MAX_INSPECT]
        with tempfile.TemporaryDirectory(prefix="pluginspector-deps-") as tmp:
            work = Path(tmp)
            packages = []
            for n, d in enumerate(picked):
                assert d.version is not None
                try:
                    _, archive = download_package(
                        PackageRef(d.ecosystem, d.name, d.version),
                        work / "deps" / str(n),
                        self.options.limits,
                    )
                except IngestError as exc:
                    issues.append(
                        CompletenessIssue(
                            reason="inspect_failed", path=d.key, analyzer="inspect", detail=str(exc)
                        )
                    )
                    continue
                packages.append(
                    {
                        "key": d.key,
                        "archive": str(archive),
                        "dest": str(work / "deps" / str(n) / "x"),
                    }
                )
            if not packages:
                return issues
            try:
                out = run_worker(
                    {"packages": packages, "limits": limits_payload(self.options.limits)}, work
                )
            except IngestError as exc:
                issues.append(
                    CompletenessIssue(reason="inspect_failed", analyzer="inspect", detail=str(exc))
                )
                return issues
        report.isolation = str(out.get("isolation") or "audit")
        if report.isolation == "audit":
            issues.append(
                CompletenessIssue(
                    reason="isolation_reduced",
                    analyzer="inspect",
                    detail="the inspect worker ran with the audit hook only (no network sandbox)",
                )
            )
        for key, result in (out.get("results") or {}).items():
            report.inspected.append(key)
            ctx.inspected[key] = [Finding.model_validate(f) for f in result.get("findings", [])]
            inner = [CompletenessIssue.model_validate(i) for i in result.get("issues", [])]
            issues += [i for i in inner if i.reason == "inspect_failed"]
            issues += _summarize(key, [i for i in inner if i.reason != "inspect_failed"])
        return issues

    def plugin_report(
        self,
        target: IngestedTarget,
        targets: set[Platform] | None,
        entry: MarketplaceEntry | None = None,
        marketplace_file: str | None = None,
        not_fetched: CompletenessIssue | None = None,
    ) -> PluginReport:
        listed = self.root_entries(target.root)
        if entry is not None and marketplace_file is not None:
            listed = [(marketplace_file, entry)]
        paths = {f.path for f in target.files}
        declared = []
        for file, e in listed:
            own = ENTRY_STANDS_FOR.get(file) in paths
            if m := entry_manifest(e, file, has_manifest=own, fetched=not_fetched is None):
                declared.append(m)
        plugin, build_issues = build_plugin(
            target, self.profiles, targets, self.options.limits, declared
        )
        plugin.marketplace_entry = entry
        ctx = AnalysisContext(
            root=target.root,
            rules=self.rules,
            profiles=self.profiles,
            read_text=_reader(target.root, self.options.limits.max_file_bytes),
        )
        dependency_report, osv_issues = self.check_dependencies(plugin, ctx)
        findings, analyzer_issues = run_analyzers(plugin, analyzers(), ctx)
        findings = apply_reach(findings, plugin, self.rules)
        issues = [not_fetched] if not_fetched else []
        issues += [*target.issues, *build_issues, *analyzer_issues, *ctx.issues, *osv_issues]
        links = told_links(plugin, ctx.read_text)
        followed: list[FollowedLink] = []
        behind: list[str] = []
        if self.options.follow_links and links:
            result = follow(links, self.linked_report, self.rules)
            followed, behind = result.links, result.not_opened
            findings += result.findings
            issues += result.issues
        # Also the ones that failed: the report says so by itself.
        opened = {x.address for x in followed} | {x.split(" (", 1)[0] for x in behind}
        regular = [
            f for f in plugin.files if not f.is_symlink and f.skipped_reason != "special_file"
        ]
        analyzed = [f for f in regular if f.skipped_reason is None]
        coverage = len(analyzed) / len(regular) if regular else float(not_fetched is None)
        done = AnalysisCompleteness(complete=not issues, coverage=round(coverage, 4), issues=issues)
        components = {c.id: c for c in plugin.components}
        risk = score(findings, components, done)
        code = summaries_for(plugin, ctx)
        card = build_card(plugin, code)
        report = PluginReport(
            plugin=plugin,
            findings=findings,
            risk_assessment=risk,
            capability_card=card,
            analysis_completeness=done,
            not_checked=not_checked(
                plugin, code, [*(x.address for x, _ in links if x.address not in opened), *behind]
            ),
            followed_links=followed,
            dependencies=dependency_report,
        )
        if self.llm is not None:
            self.review(report, ctx, components)
        return report

    def linked_report(self, link: Link) -> tuple[list[PluginReport], list[Link]]:
        """Fetch and scan one link: its reports, and the links in them."""
        child = _Scanner(
            replace(self.options, follow_links=False, follow_sources=False, llm=None, jobs=1),
            self.runner,
        )
        with tempfile.TemporaryDirectory(prefix="pluginspector-link-") as tmp:
            root, provenance = fetch_link(link, Path(tmp), self.options.limits, self.runner)
            listed = child.marketplace(root, Path(tmp)) if link.kind == "repository" else None
            if listed is not None and listed[0]:
                reports = listed[0]
            else:
                try:
                    reports = [child.plugin_report(child.subtree(root, provenance), None)]
                except NoPluginFound:  # a data or settings file: the agent reads it as text
                    if link.kind != "file":
                        raise
                    (only,) = root.iterdir()
                    only.rename(root / "SKILL.md")
                    reports = [child.plugin_report(child.subtree(root, provenance), None)]
            read = _reader(root, self.options.limits.max_file_bytes)
            inner = [x for r in reports for x, _ in told_links(r.plugin, read)]
        return reports, inner

    def review(
        self, report: PluginReport, ctx: AnalysisContext, components: dict[str, Component]
    ) -> None:
        """The optional LLM review: findings tagged, LM1/LM2 added, verdict re-scored."""
        assert self.llm is not None
        static = report.risk_assessment
        out = self.llm.run(report.plugin, report.findings, report.capability_card, ctx, self.rules)
        final = score(out.findings, components, report.analysis_completeness)
        report.findings = out.findings
        report.risk_assessment = apply_llm_floor(static, final, out.disputed)
        report.llm_usage = out.usage
        report.llm = LlmReport(
            summary=out.summary,
            confirmed=out.confirmed,
            disputed=out.disputed,
            static_score=static.score,
            static_verdict=static.verdict,
            explanations=out.explanations,
            issues=out.issues,
        )

    def entry_report(self, entry: MarketplaceEntry, marketplace_file: str) -> PluginReport:
        """A listed plugin whose source was not scanned: only the marketplace rules apply."""
        prov = Provenance(
            source=f"{entry.marketplace}:{entry.name}",
            kind="marketplace",
            fetched_at=datetime.now(UTC),
        )
        not_fetched = CompletenessIssue(
            reason="source_not_fetched",
            analyzer="marketplace",
            detail=f"{entry.source_kind} source {entry.location} was not scanned",
        )
        targets = self.options.platforms or {_MARKETPLACE_PLATFORM[marketplace_file]}
        if entry_manifest(entry, marketplace_file, has_manifest=False, fetched=False):
            # The plugin is elsewhere, but what the entry itself starts can be read right here.
            with tempfile.TemporaryDirectory(prefix="pluginspector-entry-") as tmp:
                nothing = IngestedTarget(root=Path(tmp), provenance=prov, files=[], issues=[])
                return self.plugin_report(nothing, targets, entry, marketplace_file, not_fetched)
        plugin = Plugin(
            id=hashlib.sha256(f"{prov.source}\0{entry.name}".encode()).hexdigest()[:12],
            name=entry.name,
            version=entry.version,
            targets=set(targets),
            targets_auto_detected=self.options.platforms is None,
            platforms_found=set(),
            manifests=[],
            components=[],
            files=[],
            provenance=prov,
            marketplace_entry=entry,
        )
        ctx = AnalysisContext(
            root=Path("."), rules=self.rules, profiles=self.profiles, read_text=lambda _rel: None
        )
        findings, analyzer_issues = run_analyzers(plugin, [MarketplaceAnalyzer()], ctx)
        done = AnalysisCompleteness(
            complete=False, coverage=0.0, issues=[not_fetched, *analyzer_issues, *ctx.issues]
        )
        return PluginReport(
            plugin=plugin,
            findings=findings,
            risk_assessment=score(findings, {}, done),
            capability_card=build_card(plugin, {}),
            analysis_completeness=done,
        )

    def subtree(self, root: Path, provenance: Provenance) -> IngestedTarget:
        walked = walk_tree(root, self.options.limits, self.options.exclude)
        return IngestedTarget(
            root=root, provenance=provenance, files=walked.files, issues=walked.issues
        )

    def marketplace(self, root: Path, workdir: Path) -> tuple[list[PluginReport], list[str]] | None:
        catalogs = self.catalogs(root)
        entries = [e for _, mp in catalogs if isinstance(mp, Marketplace) for e in mp.entries]
        is_plugin = any((root / m).is_file() for m in _MANIFEST_FILES)
        beside = any(e.source_kind == "local" and not is_root(e) for e in entries)
        if not catalogs or (is_plugin and not beside):
            return None
        # Reports, items still to scan and error lines, in the order they were met.
        slots: list[PluginReport | WorkItem | str] = []
        planned = 0
        if is_plugin and not any(is_root(e) for e in entries):  # a plugin that lists others
            own = Provenance(source=str(root), kind="dir", fetched_at=datetime.now(UTC))
            slots.append(WorkItem(root, own, None, root.name))
            planned = 1
        for rel, mp in catalogs:
            if isinstance(mp, str):
                slots.append(mp)
                continue
            expanded, mp_errors = expand_marketplace(root, mp)
            if self.options.follow_sources:
                fetched, fetch_errors = self.fetch_remote(mp, workdir)
                expanded += fetched
                mp_errors = [e for e in mp_errors if "remote source not fetched" not in e]
                mp_errors += fetch_errors
            slots += mp_errors
            paths = {id(entry): path for entry, path in expanded}
            for entry in mp.entries:
                if planned >= self.options.max_plugins:
                    slots.append(f"max plugins reached ({self.options.max_plugins})")
                    return self.run_items(slots)
                planned += 1
                path = paths.get(id(entry))
                if path is None:
                    if not is_plugin:  # a plugin's own catalog often lists itself by its URL
                        slots.append(self.entry_report(entry, rel))
                    continue
                prov = Provenance(
                    source=f"{mp.name}:{entry.name}",
                    kind="marketplace",
                    fetched_at=datetime.now(UTC),
                )
                slots.append(WorkItem(path, prov, entry, entry.name, rel, root))
        return self.run_items(slots)

    def catalogs(self, root: Path) -> list[tuple[str, Marketplace | str]]:
        """The marketplace files of a folder, each parsed or with why it could not be."""
        out: list[tuple[str, Marketplace | str]] = []
        for rel in sorted(MARKETPLACE_FILES):
            path = root / rel
            if not path.is_file() or path.is_symlink():
                continue
            named = "/" in rel  # a bare marketplace.json can be anything
            try:
                doc = loads_jsonc(path.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError) as exc:
                if named:
                    out.append((rel, f"{rel}: {exc}"))
                continue
            if isinstance(doc, dict) and (named or isinstance(doc.get("plugins"), list)):
                out.append((rel, parse_marketplace(doc, rel)))
            elif named:
                out.append((rel, f"{rel}: marketplace is not a JSON object"))
        return out

    def root_entries(self, root: Path) -> list[tuple[str, MarketplaceEntry]]:
        """Entries of a plugin's own marketplace file that are about the plugin itself."""
        out: dict[str, MarketplaceEntry] = {}
        for rel, mp in self.catalogs(root):
            for e in mp.entries if isinstance(mp, Marketplace) else []:
                if is_root(e) and e.declares:
                    out.setdefault(rel, e)
        return list(out.items())

    def scan_item(self, item: WorkItem) -> PluginReport:
        with tempfile.TemporaryDirectory(prefix="pluginspector-shared-") as tmp:
            root = item.root
            if item.repo is not None:
                root = with_shared_files(root, item.repo, Path(tmp), self.options.limits)
            return self.plugin_report(
                self.subtree(root, item.provenance),
                self.options.platforms,
                item.entry,
                item.marketplace_file,
            )

    def run_items(
        self, slots: list[PluginReport | WorkItem | str]
    ) -> tuple[list[PluginReport], list[str]]:
        """Scan the work items (in worker processes with --jobs > 1), keeping their order."""
        items = [s for s in slots if isinstance(s, WorkItem)]
        done: dict[int, PluginReport | str] = {}
        if self.options.jobs > 1 and self.llm is None and len(items) > 1:
            done = _run_pool(items, self.options)
        else:
            for item in items:
                try:
                    done[id(item)] = self.scan_item(item)
                except IngestError as exc:
                    done[id(item)] = f"{item.label}: {exc}"
        reports: list[PluginReport] = []
        errors: list[str] = []
        for s in slots:
            out = done[id(s)] if isinstance(s, WorkItem) else s
            if isinstance(out, str):
                errors.append(out)
            else:
                reports.append(out)
        return reports, errors

    def fetch_remote(
        self, mp: Marketplace, workdir: Path
    ) -> tuple[list[tuple[MarketplaceEntry, Path]], list[str]]:
        fetched: list[tuple[MarketplaceEntry, Path]] = []
        errors: list[str] = []
        for e in mp.entries:
            if e.source_kind == "local":
                continue
            # The entry name comes from the marketplace file: never let it shape a path.
            dest = workdir / "sources" / f"{len(fetched)}-{_SAFE_DIR.sub('_', e.name)[:64]}"
            if e.source_kind == "npm":
                if not self.options.online:
                    errors.append(f"{e.name}: npm sources need --online")
                    continue
                try:
                    fetch_package(
                        PackageRef("npm", e.location, e.version), dest, self.options.limits
                    )
                except IngestError as exc:
                    errors.append(f"{e.name}: {exc}")
                    continue
                fetched.append((e, dest))
                continue
            remote = _remote(e)
            if remote is None:
                errors.append(f"{e.name}: {e.source_kind} sources are not supported yet")
                continue
            url, sub = remote
            if sub and escapes(sub):
                errors.append(f"{e.name}: source path escapes the repository")
                continue
            try:
                clone(url, e.sha or e.ref, dest, runner=self.runner)
            except IngestError as exc:
                errors.append(f"{e.name}: {exc}")
                continue
            fetched.append((e, dest / sub if sub else dest))
        return fetched, errors


_WORKER_SCANNER: _Scanner | None = None


def _scan_in_worker(item: WorkItem, options: ScanOptions) -> str:
    """Worker-process side of --jobs: the plugin report as JSON, or ``"!" + error``."""
    global _WORKER_SCANNER
    if _WORKER_SCANNER is None:
        _WORKER_SCANNER = _Scanner(options)
    try:
        return _WORKER_SCANNER.scan_item(item).model_dump_json()
    except IngestError as exc:
        return f"!{item.label}: {exc}"


def _run_pool(items: list[WorkItem], options: ScanOptions) -> dict[int, PluginReport | str]:
    ctx = multiprocessing.get_context("spawn")
    with ProcessPoolExecutor(max_workers=min(options.jobs, len(items)), mp_context=ctx) as pool:
        futures = [pool.submit(_scan_in_worker, item, options) for item in items]
        out: dict[int, PluginReport | str] = {}
        for item, fut in zip(items, futures, strict=True):
            text = fut.result()
            out[id(item)] = (
                text[1:] if text.startswith("!") else PluginReport.model_validate_json(text)
            )
    return out


_SAFE_DIR = re.compile(r"[^A-Za-z0-9._-]|^\.+")


def _remote(e: MarketplaceEntry) -> tuple[str, str] | None:
    """The git URL to clone for a remote marketplace entry, and the subdirectory inside it."""
    if e.source_kind == "github":
        return f"https://github.com/{e.location}", ""
    if e.source_kind in ("git", "url"):
        return e.location, ""
    if e.source_kind == "git-subdir":
        scheme, sep, rest = e.location.partition("://")
        repo, _, sub = rest.partition("//")
        return (f"{scheme}{sep}{repo}", sub) if sep else None
    return None


def _registry_reports(
    spec: str, scanner: _Scanner, workdir: Path
) -> tuple[list[PluginReport], list[str]]:
    """One plugin report per MCP Registry server the spec names."""
    reports: list[PluginReport] = []
    errors: list[str] = []
    servers = load_servers(spec, online=scanner.options.online)
    for n, server in enumerate(servers):
        if len(reports) >= scanner.options.max_plugins:
            errors.append(f"max plugins reached ({scanner.options.max_plugins})")
            break
        name, version = server.get("name"), server.get("version")
        dest = workdir / "registry" / str(n)
        server_to_tree(server, dest)
        prov = Provenance(
            source=f"registry:{name}@{version}", kind="registry", fetched_at=datetime.now(UTC)
        )
        try:
            reports.append(
                scanner.plugin_report(scanner.subtree(dest, prov), scanner.options.platforms)
            )
        except IngestError as exc:
            errors.append(f"{name}: {exc}")
    return reports, errors


def scan_target(
    spec: str,
    options: ScanOptions,
    runner: Runner = subprocess.run,
    *,
    llm_provider: Provider | None = None,
) -> Report:
    """``llm_provider`` stands in for the configured provider (tests only)."""
    scanner = _Scanner(options, runner, llm_provider=llm_provider)
    report = _scan(spec, options, scanner, runner)
    if options.previous:
        from pluginspector.update.previous import apply_previous, load_previous

        report = apply_previous(report, load_previous(options.previous, options), scanner.rules)
    if options.baseline is not None:
        from pluginspector.baseline import apply_baseline, load_baseline

        report = apply_baseline(report, load_baseline(options.baseline), date.today())
    return report


def _scan(spec: str, options: ScanOptions, scanner: _Scanner, runner: Runner) -> Report:
    with tempfile.TemporaryDirectory(prefix="pluginspector-") as tmp:
        workdir = Path(tmp)
        if spec.startswith("registry:") and not Path(spec).exists():
            return redact(build_report(spec, *_registry_reports(spec, scanner, workdir)))
        target = ingest_target(
            spec, workdir, options.limits, options.exclude, runner, online=options.online
        )
        reports: list[PluginReport] = []
        errors: list[str] = []
        mp = scanner.marketplace(target.root, workdir)
        if mp is not None:
            reports, errors = mp
        elif options.recursive:
            slots: list[PluginReport | WorkItem | str] = []
            for child in list_children(target.root):
                if len(slots) >= options.max_plugins:
                    errors.append(f"max plugins reached ({options.max_plugins})")
                    break
                prov = target.provenance.model_copy(update={"source": f"{spec}/{child.name}"})
                slots.append(WorkItem(child, prov, None, child.name, repo=target.root))
            reports, run_errors = scanner.run_items(slots)
            errors = run_errors + errors
        else:
            reports.append(scanner.plugin_report(target, options.platforms))
        return redact(build_report(spec, reports, errors))
