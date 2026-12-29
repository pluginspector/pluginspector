"""Assemble the plugin model from an ingested target."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from pathlib import Path

from pluginspector.ingest.errors import NoPluginFound
from pluginspector.ingest.limits import IngestLimits
from pluginspector.ingest.target import IngestedTarget
from pluginspector.ir.components import build_components
from pluginspector.ir.detect import detect_platforms
from pluginspector.models import (
    CompletenessIssue,
    Component,
    ComponentKind,
    Manifest,
    Platform,
    Plugin,
)
from pluginspector.reach.profiles import Profile
from pluginspector.reach.reach import compute_reach

_INERT = {ComponentKind.DOC, ComponentKind.ASSET}
_CODE = (
    r"[\w.@+~/\\${}:-]*\.(?:py|pyw|js|mjs|cjs|ts|mts|sh|bash|zsh|ps1|rb|pl|php|lua|go|bat|cmd|jar)"
)
# What a text tells the agent to run, and the files that it links to.
_RUNS = re.compile(
    r"(?:\b(?:python[\d.]*|node|bun|deno run|bash|sh|zsh|source|ruby|perl|php|tsx"
    r"|uv run|pwsh|java -jar)"
    rf"[ \t]+(?:-[\w-]+[ \t]+)*[\"']?({_CODE})\b"
    rf"|(?<![\w/.-])((?:\./|scripts/|bin/|\$\{{\w+\}}/){_CODE})\b)"
)
_LINKS = re.compile(r"\]\((?!\w+:|#|/)([^)\s#]+)[^)]*\)")
_CODE_FILE = re.compile(rf"^{_CODE}$")
_TEXTS = {
    ComponentKind.SKILL, ComponentKind.COMMAND, ComponentKind.AGENT, ComponentKind.MODE,
    ComponentKind.RULE, ComponentKind.CONTEXT_FILE,
}  # fmt: skip


def _client_without_manifest(target: IngestedTarget, components: list[Component]) -> Platform:
    """Modes and a `.bob` folder are Bob's; anything else could be for every client."""
    bob = target.root.resolve().name == ".bob"
    if (
        bob
        or any(c.kind is ComponentKind.MODE for c in components)
        or any(f.path.startswith(".bob/") or "/.bob/" in f.path for f in target.files)
    ):
        return Platform.BOB
    return Platform.PORTABLE


def _not_in_a_single_file(
    target: IngestedTarget, components: list[Component]
) -> list[CompletenessIssue]:
    """One file was scanned alone: the files that it runs or links to were not seen."""
    if target.provenance.kind != "file" or not components:
        return []
    here = Path(target.provenance.source)
    named: list[str] = []
    for c in components:
        for t in c.exec_targets:
            named += [w for w in t.argv if _CODE_FILE.match(w) and "://" not in w]
        for block in c.text_blocks if c.kind in _TEXTS else ():
            named += [m.group(1) or m.group(2) for m in _RUNS.finditer(block.text)]
            links = _LINKS.findall(block.text)
            named += [x for x in links if (here.parent / x).is_file()]
        if c.kind is ComponentKind.MODE:
            folder = here.parent / f"rules-{c.metadata.get('slug')}"
            named += [f"{folder.name}/"] if folder.is_dir() else []
    names = [n for n in dict.fromkeys(named) if n.replace("\\", "/").split("/")[-1] != here.name]
    if not names:
        return []
    more = f" and {len(names) - 5} more" if len(names) > 5 else ""  # noqa: PLR2004
    detail = f"only this file was scanned, not {', '.join(names[:5])}{more}: scan the whole folder"
    return [CompletenessIssue(reason="missing_files", path=here.name, detail=detail)]


def _fallback_name(target: IngestedTarget) -> str:
    """A name for a target without a manifest: of what the user typed, not of a temp folder."""
    if target.provenance.kind == "file":  # scanned from a copy in a temp folder
        return Path(target.provenance.source).name
    if target.provenance.kind != "git":
        return target.root.resolve().name  # also for "."
    path = target.provenance.source.split("#", 1)[0].rstrip("/")
    return re.split(r"[/:]", path)[-1].removesuffix(".git") or target.root.name


def build_plugin(
    target: IngestedTarget,
    profiles: dict[Platform, list[Profile]],
    targets: set[Platform] | None,
    limits: IngestLimits = IngestLimits(),
    declared: Sequence[Manifest] = (),
) -> tuple[Plugin, list[CompletenessIssue]]:
    manifests, components, issues = build_components(target.root, target.files, limits, declared)
    if not manifests and all(c.kind in _INERT for c in components):
        raise NoPluginFound(f"no plugin found in {target.provenance.source}")
    found = detect_platforms(manifests, profiles)
    chosen = set(targets) if targets else (found or {_client_without_manifest(target, components)})
    issues += _not_in_a_single_file(target, components)
    name = next((m.name for m in manifests if m.name), None) or _fallback_name(target)
    version = next((m.version for m in manifests if m.version), None)
    pid = hashlib.sha256(f"{target.provenance.source}\0{name}".encode()).hexdigest()[:12]
    plugin = Plugin(
        id=pid,
        name=name,
        version=version,
        targets=chosen,
        targets_auto_detected=targets is None,
        platforms_found=found,
        manifests=manifests,
        components=components,
        files=target.files,
        provenance=target.provenance,
    )
    compute_reach(plugin, target.root, profiles)
    return plugin, issues
