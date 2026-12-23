"""Property tests: every parser of plugin content fails only in its declared way."""

from __future__ import annotations

import contextlib
import io
import json
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest
import yaml
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from fuzz.targets import TARGETS
from pluginspector.ingest.archive import extract_archive
from pluginspector.ingest.errors import IngestError
from pluginspector.ingest.limits import IngestLimits
from pluginspector.parse.jsonc import loads_jsonc
from pluginspector.parse.safe_yaml import load_yaml

json_values = st.recursive(
    st.none()
    | st.booleans()
    | st.integers(min_value=-(2**53), max_value=2**53)
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=20),
    lambda inner: (
        st.lists(inner, max_size=5) | st.dictionaries(st.text(max_size=8), inner, max_size=5)
    ),
    max_leaves=25,
)


@pytest.mark.parametrize("name", sorted(TARGETS))
@given(data=st.binary(max_size=4096))
def test_target_never_raises_undeclared(name: str, data: bytes) -> None:
    TARGETS[name](data)


@given(json_values)
def test_jsonc_roundtrips_json(value: Any) -> None:
    assert loads_jsonc(json.dumps(value)) == value


@given(json_values)
def test_jsonc_ignores_comments(value: Any) -> None:
    text = json.dumps(value, indent=1)
    commented = "/* c */" + text.replace("\n", "\n// c\n") + "// end"
    assert loads_jsonc(commented) == value


@given(st.text(max_size=40))
def test_yaml_rejects_tags(suffix: str) -> None:
    # Refused as an unsafe tag, or as unreadable YAML when the suffix breaks the document:
    # never constructed.
    with pytest.raises((ValueError, yaml.YAMLError)):
        load_yaml("a: !!python/object/apply:os.system ['echo " + suffix.replace("'", "") + "']\n")


NAMES = ["a.md", "../x", "/abs", "C:/x", "a/../../x", "a\x00b", "ok/b.json", "./c.md", "..\\x"]
member_names = st.one_of(st.sampled_from(NAMES), st.text(min_size=1, max_size=30))


def _zip(names: list[str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for n in names:
            zf.writestr(zipfile.ZipInfo(n.replace("\x00", "_") or "_"), b"data")
    return buf.getvalue()


def _tar(members: list[tuple[str, str]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, kind in members:
            info = tarfile.TarInfo(name.replace("\x00", "_") or "_")
            if kind == "file":
                info.size = 4
                tf.addfile(info, io.BytesIO(b"data"))
            else:
                info.type = tarfile.SYMTYPE if kind == "symlink" else tarfile.LNKTYPE
                info.linkname = "../../outside"
                tf.addfile(info)
    return buf.getvalue()


def _assert_inside(dest: Path, outside: Path) -> None:
    root = dest.resolve()
    for p in dest.rglob("*"):
        assert p.resolve() == root or root in p.resolve().parents, p
    assert not outside.exists()


@pytest.mark.filterwarnings("ignore:Duplicate name")
@settings(suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(
    zip_names=st.lists(member_names, max_size=6),
    tar_members=st.lists(
        st.tuples(member_names, st.sampled_from(["file", "symlink", "hardlink"])), max_size=6
    ),
)
def test_archive_extraction_stays_inside(
    tmp_path_factory: pytest.TempPathFactory,
    zip_names: list[str],
    tar_members: list[tuple[str, str]],
) -> None:
    base = tmp_path_factory.mktemp("arch")
    outside = base / "outside"
    for suffix, data in ((".zip", _zip(zip_names)), (".tar", _tar(tar_members))):
        archive = base / f"a{suffix}"
        archive.write_bytes(data)
        dest = base / "work" / suffix.strip(".") / "dest"
        with contextlib.suppress(IngestError):
            extract_archive(archive, dest, IngestLimits())
        _assert_inside(dest, outside)
