import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from pluginspector.ingest.archive import extract_archive
from pluginspector.ingest.errors import IngestError
from pluginspector.ingest.limits import IngestLimits
from pluginspector.models import CompletenessIssue


def _zip(path: Path, members: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            z.writestr(name, data)
    return path


def test_normal_zip_extracted(tmp_path: Path) -> None:
    a = _zip(tmp_path / "p.zip", {"a/b.txt": b"hi"})
    dest = tmp_path / "out"
    assert extract_archive(a, dest, IngestLimits()) == []
    assert (dest / "a/b.txt").read_text() == "hi"


def test_zip_slip_member_skipped(tmp_path: Path) -> None:
    a = _zip(tmp_path / "p.zip", {"../evil.txt": b"x"})
    dest = tmp_path / "out"
    issues = extract_archive(a, dest, IngestLimits())
    assert not (dest.parent / "evil.txt").exists()
    assert issues == [CompletenessIssue(reason="unsafe_member", path="../evil.txt")]


def test_absolute_member_skipped(tmp_path: Path) -> None:
    a = _zip(tmp_path / "p.zip", {"/tmp/abs.txt": b"x"})
    issues = extract_archive(a, tmp_path / "out", IngestLimits())
    assert [i.reason for i in issues] == ["unsafe_member"]


def test_tar_symlink_member_skipped(tmp_path: Path) -> None:
    a = tmp_path / "p.tar"
    with tarfile.open(a, "w") as t:
        info = tarfile.TarInfo("link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        t.addfile(info)
        data = b"ok"
        f = tarfile.TarInfo("ok.txt")
        f.size = len(data)
        t.addfile(f, io.BytesIO(data))
    dest = tmp_path / "out"
    issues = extract_archive(a, dest, IngestLimits())
    assert not (dest / "link").exists()
    assert not (dest / "link").is_symlink()
    assert (dest / "ok.txt").read_text() == "ok"
    assert [i.reason for i in issues] == ["unsafe_member"]


def test_zip_bomb_ratio_rejected(tmp_path: Path) -> None:
    a = _zip(tmp_path / "bomb.zip", {"zeros": b"\x00" * (1024 * 1024)})
    with pytest.raises(IngestError, match="compression ratio"):
        extract_archive(a, tmp_path / "out", IngestLimits(max_compression_ratio=10))


def test_member_count_cap(tmp_path: Path) -> None:
    a = _zip(tmp_path / "p.zip", {f"f{i}": b"x" for i in range(4)})
    with pytest.raises(IngestError, match="too many members"):
        extract_archive(a, tmp_path / "out", IngestLimits(max_files=3))


def test_truncated_tar_is_an_ingest_error(tmp_path: Path) -> None:
    import tarfile

    info = tarfile.TarInfo("package/huge.bin")
    info.size = 1024**3  # the header promises 1 GiB; the file ends right after it
    archive = tmp_path / "a.tgz"
    archive.write_bytes(info.tobuf(format=tarfile.GNU_FORMAT))
    with pytest.raises(IngestError, match="not a valid tar archive"):
        extract_archive(archive, tmp_path / "out", IngestLimits())
