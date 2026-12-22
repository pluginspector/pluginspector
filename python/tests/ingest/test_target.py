import subprocess
import zipfile
from pathlib import Path
from typing import Any

import pytest

from pluginspector.ingest.errors import IngestError
from pluginspector.ingest.target import ingest_target, list_children


def test_dir_target(tmp_path: Path) -> None:
    src = tmp_path / "p"
    src.mkdir()
    (src / "plugin.json").write_text("{}")
    t = ingest_target(str(src), tmp_path / "work")
    assert t.provenance.kind == "dir"
    assert t.root == src
    assert [f.path for f in t.files] == ["plugin.json"]


def test_single_skill_file(tmp_path: Path) -> None:
    f = tmp_path / "SKILL.md"
    f.write_text("---\nname: x\ndescription: d\n---\n")
    t = ingest_target(str(f), tmp_path / "work")
    assert t.provenance.kind == "file"
    assert [p.name for p in t.root.iterdir()] == ["SKILL.md"]


def test_zip_target(tmp_path: Path) -> None:
    a = tmp_path / "p.zip"
    with zipfile.ZipFile(a, "w") as z:
        z.writestr("plugin.json", "{}")
    t = ingest_target(str(a), tmp_path / "work")
    assert t.provenance.kind == "archive"
    assert [f.path for f in t.files] == ["plugin.json"]


def test_git_target_uses_ref(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def fake(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        if "clone" in argv:
            Path(argv[-1]).mkdir(parents=True)
        return subprocess.CompletedProcess(argv, 0, stdout="a" * 40, stderr="")

    t = ingest_target("https://github.com/o/r#v1.2", tmp_path / "work", runner=fake)
    clone_argv = calls[0]
    assert clone_argv[clone_argv.index("--branch") + 1] == "v1.2"
    assert t.provenance.kind == "git"


def test_missing_target(tmp_path: Path) -> None:
    with pytest.raises(IngestError, match="target not found"):
        ingest_target(str(tmp_path / "nope"), tmp_path / "work")


def test_list_children_skips_hidden(tmp_path: Path) -> None:
    for name in ["b", "a", ".hidden"]:
        (tmp_path / name).mkdir()
    (tmp_path / "file").write_text("x")
    assert [p.name for p in list_children(tmp_path)] == ["a", "b"]
