"""Which clients a plugin was written for, judged from its manifests."""

from __future__ import annotations

from pluginspector.models import FileKind, Manifest, Platform
from pluginspector.reach.profiles import ManifestSpec, Profile


def _own_specs(profile: Profile, profiles: dict[Platform, list[Profile]]) -> list[ManifestSpec]:
    """Manifest specs a profile declares itself, not ones it inherits through ``extends``."""
    if profile.extends is None:
        return profile.manifests
    parent = next((p for p in profiles.get(profile.extends, []) if p.variant == "default"), None)
    inherited = {(s.glob, s.kind, s.schema_rule) for s in (parent.manifests if parent else [])}
    return [s for s in profile.manifests if (s.glob, s.kind, s.schema_rule) not in inherited]


def detect_platforms(
    manifests: list[Manifest], profiles: dict[Platform, list[Profile]]
) -> set[Platform]:
    found: set[Platform] = set()
    portable_claimed = False
    for platform, variants in profiles.items():
        if platform == Platform.PORTABLE:
            continue
        for profile in variants:
            hits = [m for s in _own_specs(profile, profiles) for m in manifests if s.matches(m)]
            if hits:
                found.add(platform)
                portable_claimed |= any(m.platform_hint == FileKind.MANIFEST_PORTABLE for m in hits)
    if not portable_claimed:
        for profile in profiles.get(Platform.PORTABLE, []):
            if any(s.matches(m) for s in profile.manifests for m in manifests):
                found.add(Platform.PORTABLE)
    return found
