"""OSV advisories: match a record against an exact version; offline snapshots; OSV.dev."""

from __future__ import annotations

import json
import zipfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, Protocol

from pluginspector.deps.python import normalize_pypi
from pluginspector.deps.versions import pep440_key, semver_key
from pluginspector.models import CompletenessIssue, Dependency, Severity, Vulnerability

ECOSYSTEMS = ("npm", "PyPI")
MAX_RECORD_BYTES = 1024 * 1024
_SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}

Lookup = tuple[dict[str, list[Vulnerability]], list[CompletenessIssue]]


class OsvSource(Protocol):
    def lookup(self, deps: list[Dependency]) -> Lookup: ...


def norm_name(ecosystem: str, name: str) -> str:
    return normalize_pypi(name) if ecosystem == "PyPI" else name


def _key_fn(ecosystem: str) -> Callable[[str], tuple[Any, ...] | None]:
    return pep440_key if ecosystem == "PyPI" else semver_key


def _packages(record: dict[str, Any], ecosystem: str, name: str) -> Iterator[dict[str, Any]]:
    want = norm_name(ecosystem, name)
    for a in record.get("affected") or []:
        pkg = a.get("package") if isinstance(a, dict) else None
        if (
            isinstance(pkg, dict)
            and pkg.get("ecosystem") == ecosystem
            and norm_name(ecosystem, str(pkg.get("name", ""))) == want
        ):
            yield a


def _in_range(events: list[Any], v: tuple[Any, ...], key: Callable[[str], Any]) -> bool:
    start: tuple[Any, ...] | None = None
    for ev in events:
        if not isinstance(ev, dict):
            continue
        if "introduced" in ev:
            start = key(str(ev["introduced"]))
        elif "fixed" in ev and start is not None:
            fixed = key(str(ev["fixed"]))
            if fixed is not None and start <= v < fixed:
                return True
            start = None
        elif "last_affected" in ev and start is not None:
            last = key(str(ev["last_affected"]))
            if last is not None and start <= v <= last:
                return True
            start = None
    return start is not None and start <= v


def affected(record: dict[str, Any], ecosystem: str, name: str, version: str) -> bool:
    """Whether ``record`` says ``name@version`` in ``ecosystem`` is vulnerable."""
    key = _key_fn(ecosystem)
    v = key(version)
    for a in _packages(record, ecosystem, name):
        versions = a.get("versions") or []
        if version in versions or (v is not None and any(key(str(x)) == v for x in versions)):
            return True
        if v is None:
            continue
        for r in a.get("ranges") or []:
            if (
                isinstance(r, dict)
                and r.get("type") in ("SEMVER", "ECOSYSTEM")
                and _in_range(list(r.get("events") or []), v, key)
            ):
                return True
    return False


def _severity(record: dict[str, Any]) -> Severity:
    specific = record.get("database_specific")
    label = specific.get("severity") if isinstance(specific, dict) else None
    if isinstance(label, str) and label.upper() in _SEVERITY:
        return _SEVERITY[label.upper()]
    for s in record.get("severity") or []:
        try:
            score = float(s.get("score", "")) if isinstance(s, dict) else None
        except ValueError:
            continue
        if score is not None:
            if score >= 9:
                return Severity.CRITICAL
            if score >= 7:
                return Severity.HIGH
            return Severity.MEDIUM if score >= 4 else Severity.LOW
    return Severity.HIGH


def to_vulnerability(
    record: dict[str, Any], ecosystem: str | None = None, name: str | None = None
) -> Vulnerability:
    """``fixed`` lists the fixed versions for ``name`` (all packages when not given)."""
    entries = (
        list(_packages(record, ecosystem, name))
        if ecosystem and name
        else [a for a in record.get("affected") or [] if isinstance(a, dict)]
    )
    fixed = [
        str(ev["fixed"])
        for a in entries
        for r in a.get("ranges") or []
        for ev in (r.get("events") or [])
        if isinstance(ev, dict) and "fixed" in ev
    ]
    rid = str(record.get("id", ""))
    return Vulnerability(
        id=rid,
        aliases=[str(a) for a in record.get("aliases") or []],
        summary=str(record.get("summary") or record.get("details", ""))[:300],
        severity=_severity(record),
        fixed=list(dict.fromkeys(fixed)),
        url=f"https://osv.dev/vulnerability/{rid}",
    )


def checkable(deps: list[Dependency]) -> list[Dependency]:
    """Registry dependencies with an exact version: the ones OSV can answer for."""
    return [d for d in deps if d.version and d.source == "registry" and d.ecosystem in ECOSYSTEMS]


def match(records: list[dict[str, Any]], deps: list[Dependency]) -> dict[str, list[Vulnerability]]:
    out: dict[str, list[Vulnerability]] = {}
    for d in deps:
        assert d.version is not None
        for r in records:
            if affected(r, d.ecosystem, d.name, d.version):
                vulns = out.setdefault(d.key, [])
                if all(v.id != r.get("id") for v in vulns):
                    vulns.append(to_vulnerability(r, d.ecosystem, d.name))
    return out


class OfflineOsv:
    """An OSV snapshot: ``<root>/<ecosystem>/all.zip`` and/or ``<root>/<ecosystem>/*.json``."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def _raw_records(self, ecosystem: str) -> Iterator[bytes]:
        folder = self.root / ecosystem
        archive = folder / "all.zip"
        if archive.is_file():
            with zipfile.ZipFile(archive) as z:
                for info in z.infolist():
                    if info.filename.endswith(".json") and info.file_size <= MAX_RECORD_BYTES:
                        yield z.read(info)
        for f in sorted(folder.glob("*.json")) if folder.is_dir() else []:
            if f.stat().st_size <= MAX_RECORD_BYTES:
                yield f.read_bytes()

    def lookup(self, deps: list[Dependency]) -> Lookup:
        wanted = checkable(deps)
        vulns: dict[str, list[Vulnerability]] = {}
        issues: list[CompletenessIssue] = []
        for eco in ECOSYSTEMS:
            mine = [d for d in wanted if d.ecosystem == eco]
            if not mine:
                continue
            folder = self.root / eco
            if not folder.is_dir():
                issues.append(
                    CompletenessIssue(
                        reason="osv_unavailable",
                        analyzer="osv",
                        detail=f"no offline OSV snapshot for {eco} in {self.root}",
                    )
                )
                continue
            needles = {
                f'"{v}"'.encode()
                for d in mine
                for n in (d.name.lower(), norm_name(eco, d.name))
                for v in (n, n.replace("-", "_"), n.replace("-", "."))
            }
            records = []
            try:
                for raw in self._raw_records(eco):
                    lowered = raw.lower()
                    if any(n in lowered for n in needles):
                        try:
                            rec = json.loads(raw)
                        except ValueError:
                            continue
                        if isinstance(rec, dict):
                            records.append(rec)
            except (OSError, zipfile.BadZipFile) as exc:
                issues.append(
                    CompletenessIssue(reason="osv_unavailable", analyzer="osv", detail=str(exc))
                )
                continue
            vulns.update(match(records, mine))
        return vulns, issues
