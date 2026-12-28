"""Assemble the plugin model from an ingested target."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence

from pluginspector.ingest.errors import NoPluginFound
from pluginspector.ingest.limits import IngestLimits
from pluginspector.ingest.target import IngestedTarget
from pluginspector.ir.components import build_components
from pluginspector.ir.detect import detect_platforms
from pluginspector.models import CompletenessIssue, ComponentKind, Manifest, Platform, Plugin
from pluginspector.reach.profiles import Profile
from pluginspector.reach.reach import compute_reach

_INERT = {ComponentKind.DOC, ComponentKind.ASSET}


def _fallback_name(target: IngestedTarget) -> str:
    """A name for a target without a manifest: of what the user typed, not of a temp folder."""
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
    chosen = set(targets) if targets else (found or {Platform.PORTABLE})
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
