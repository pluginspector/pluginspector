"""Resolve any target spec (dir, file, archive, git URL, npm/PyPI package) into a local tree."""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from pluginspector.ingest.archive import extract_archive, is_archive
from pluginspector.ingest.errors import IngestError
from pluginspector.ingest.git import Runner, clone, parse_git_spec
from pluginspector.ingest.limits import IngestLimits
from pluginspector.ingest.local import walk_tree
from pluginspector.ingest.packages import fetch_package, parse_package_spec
from pluginspector.models import CompletenessIssue, FileEntry, Provenance


@dataclass
class IngestedTarget:
    root: Path
    provenance: Provenance
    files: list[FileEntry] = field(default_factory=list)
    issues: list[CompletenessIssue] = field(default_factory=list)


def _now() -> datetime:
    return datetime.now(UTC)


def ingest_target(
    spec: str,
    workdir: Path,
    limits: IngestLimits = IngestLimits(),
    exclude: Sequence[str] = (),
    runner: Runner = subprocess.run,
    online: bool = False,
) -> IngestedTarget:
    path = Path(spec)
    issues: list[CompletenessIssue] = []
    package = parse_package_spec(spec) if spec.startswith(("npm:", "pypi:")) else None
    if spec.startswith(("npm:", "pypi:")) and not path.exists():
        if package is None:
            raise IngestError(f"not a valid package spec: {spec}")
        if not online:
            raise IngestError("npm: and pypi: targets need --online")
        root = workdir / "package"
        prov, issues = fetch_package(package, root, limits)
    elif path.is_dir():
        root, prov = path, Provenance(source=spec, kind="dir", fetched_at=_now())
    elif path.is_file() and is_archive(path):
        root = workdir / "extract"
        issues = extract_archive(path, root, limits)
        prov = Provenance(source=spec, kind="archive", fetched_at=_now())
    elif path.is_file():
        root = workdir / "single"
        root.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, root / path.name)
        prov = Provenance(source=spec, kind="file", fetched_at=_now())
    else:
        try:
            url, ref = parse_git_spec(spec)
        except IngestError:
            raise IngestError(f"target not found: {spec}") from None
        root = workdir / "git"
        workdir.mkdir(parents=True, exist_ok=True)
        prov = clone(url, ref, root, runner=runner)
    walked = walk_tree(root, limits, exclude)
    return IngestedTarget(
        root=root, provenance=prov, files=walked.files, issues=issues + walked.issues
    )


def list_children(root: Path) -> list[Path]:
    return sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith("."))
