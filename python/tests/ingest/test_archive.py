import io
import sys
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


def test_corrupt_member_is_skipped_not_a_crash(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("good.md", b"fine")
        zf.writestr("bad.md", b"original-data")
    data = buf.getvalue().replace(b"original-data", b"corrupted-dat")  # same size, wrong CRC
    archive = tmp_path / "p.zip"
    archive.write_bytes(data)
    issues = extract_archive(archive, tmp_path / "out", IngestLimits())
    assert (tmp_path / "out" / "good.md").read_bytes() == b"fine"
    assert not (tmp_path / "out" / "bad.md").exists()
    assert [(i.reason, i.path) for i in issues] == [("unreadable_member", "bad.md")]


def test_tar_never_probes_xz_or_bz2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 18 bytes that read as a legacy .lzma header asking for a 4 GiB dictionary: probing
    # every compression ("r:*") allocates it. Only plain and gzip tars are supported.
    import bz2
    import lzma

    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("xz/bz2 decoder constructed")

    monkeypatch.setattr(lzma, "LZMAFile", boom)
    monkeypatch.setattr(bz2, "BZ2File", boom)
    archive = tmp_path / "p.tar"
    archive.write_bytes(b"\n" + b"\xff" * 16 + b"\x0f")
    with pytest.raises(IngestError):
        extract_archive(archive, tmp_path / "out", IngestLimits())


@pytest.mark.parametrize("flag", ["method", "encrypted"])
def test_unsupported_zip_member_is_skipped(tmp_path: Path, flag: str) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("good.md", b"fine")
        zf.writestr("odd.md", b"data")
    data = bytearray(buf.getvalue())
    # Patch the central-directory entry of odd.md: compression method 99 (AES), or the
    # encrypted bit.
    cd = data.rfind(b"PK\x01\x02")
    if flag == "method":
        data[cd + 10 : cd + 12] = (99).to_bytes(2, "little")
    else:
        data[cd + 8] |= 0x01
    archive = tmp_path / "p.zip"
    archive.write_bytes(bytes(data))
    issues = extract_archive(archive, tmp_path / "out", IngestLimits())
    assert (tmp_path / "out" / "good.md").exists()
    assert [(i.reason, i.path) for i in issues] == [("unreadable_member", "odd.md")]


def test_truncated_gzip_tar_is_an_ingest_error(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("a.md")
        info.size = 4
        tf.addfile(info, io.BytesIO(b"data"))
    archive = tmp_path / "p.tar.gz"
    archive.write_bytes(buf.getvalue()[:20])
    with pytest.raises(IngestError):
        extract_archive(archive, tmp_path / "out", IngestLimits())


def test_zip_with_invalid_utf8_name_is_an_ingest_error_or_skipped(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("good.md", b"fine")
        zf.writestr("né.md", b"data")  # stored with the UTF-8 flag
    data = buf.getvalue().replace("né.md".encode(), b"n\xd3x.md")  # invalid UTF-8, same length
    archive = tmp_path / "p.zip"
    archive.write_bytes(data)
    try:
        issues = extract_archive(archive, tmp_path / "out", IngestLimits())
    except IngestError:
        return
    assert (tmp_path / "out" / "good.md").exists()
    assert issues


def test_zip_needing_a_newer_zip_version_is_an_ingest_error(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("a.md", b"data")
    data = bytearray(buf.getvalue())
    cd = data.rfind(b"PK\x01\x02")
    data[cd + 6 : cd + 8] = (211).to_bytes(2, "little")  # "version needed to extract" 21.1
    archive = tmp_path / "p.zip"
    archive.write_bytes(bytes(data))
    with pytest.raises(IngestError):
        extract_archive(archive, tmp_path / "out", IngestLimits())


def test_zip_member_with_undecodable_local_name_is_skipped(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("good.md", b"fine")
        zf.writestr("né.md", b"data")  # UTF-8 flag set in both headers
    raw = buf.getvalue()
    name = "né.md".encode()
    first = raw.index(name)  # the local header copy comes before the central directory
    data = raw[:first] + b"n\xfax.md" + raw[first + len(name) :]
    archive = tmp_path / "p.zip"
    archive.write_bytes(data)
    issues = extract_archive(archive, tmp_path / "out", IngestLimits())
    assert (tmp_path / "out" / "good.md").exists()
    assert [i.reason for i in issues] == ["unreadable_member"]


def test_tar_symlink_chain_stays_inside(tmp_path: Path) -> None:
    """A link to a folder outside, then a file "inside" the link: nothing lands outside."""
    outside = tmp_path / "outside"
    outside.mkdir()
    a = tmp_path / "p.tar"
    with tarfile.open(a, "w") as t:
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = str(outside)
        t.addfile(link)
        data = b"escaped"
        f = tarfile.TarInfo("link/escape.txt")
        f.size = len(data)
        t.addfile(f, io.BytesIO(data))
    dest = tmp_path / "out"
    issues = extract_archive(a, dest, IngestLimits())
    assert list(outside.iterdir()) == []
    assert not (dest / "link").is_symlink()
    assert "unsafe_member" in [i.reason for i in issues]


@pytest.mark.skipif(sys.platform == "win32", reason="creating symlinks needs privileges")
def test_zip_member_through_existing_symlink_stays_inside(tmp_path: Path) -> None:
    """The containment check resolves links already in the destination (zip has no filter)."""
    outside = tmp_path / "outside"
    outside.mkdir()
    dest = tmp_path / "out"
    dest.mkdir()
    (dest / "pre").symlink_to(outside, target_is_directory=True)
    a = _zip(tmp_path / "p.zip", {"pre/escape.txt": b"escaped"})
    issues = extract_archive(a, dest, IngestLimits())
    assert list(outside.iterdir()) == []
    assert issues == [CompletenessIssue(reason="unsafe_member", path="pre/escape.txt")]
