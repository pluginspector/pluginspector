from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import pytest

from pluginspector.ingest.target import IngestedTarget
from pluginspector.ir.build import _fallback_name
from pluginspector.models import Provenance


@pytest.mark.parametrize(
    ("source", "kind", "want"),
    [
        ("https://github.com/owner/agent-skills", "git", "agent-skills"),
        ("https://github.com/owner/agent-skills.git#v1.0", "git", "agent-skills"),
        ("git@github.com:agent-skills.git", "git", "agent-skills"),
        ("/home/me/tidy", "dir", "git"),
    ],
)
def test_a_target_without_a_manifest(source: str, kind: Literal["git", "dir"], want: str) -> None:
    where = Provenance(source=source, kind=kind, fetched_at=datetime.now(UTC))
    target = IngestedTarget(root=Path("/tmp/x/git"), provenance=where, files=[], issues=[])
    assert _fallback_name(target) == want


def test_the_current_folder_has_a_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "tidy").mkdir()
    monkeypatch.chdir(tmp_path / "tidy")
    where = Provenance(source=".", kind="dir", fetched_at=datetime.now(UTC))
    target = IngestedTarget(root=Path("."), provenance=where, files=[], issues=[])
    assert _fallback_name(target) == "tidy"
