"""What the sdist ships: never the fetched public corpus.

The corpus is third-party code cached under tests/corpus/.cache/ (`make corpus`). The
repository's .gitignore un-ignores some names anywhere (`!.env.example`), which once let
files from a cached repo into a locally built sdist. Release builds run on a fresh checkout,
where the cache is absent, so this check bites on a machine that has fetched the corpus.
"""

import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

PYTHON = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(shutil.which("uv") is None, reason="needs uv")
def test_sdist_excludes_fetched_corpus(tmp_path: Path) -> None:
    subprocess.run(  # noqa: S603 - fixed arguments
        [
            str(shutil.which("uv")),
            "build",
            "--sdist",
            "--offline",
            "--quiet",
            "--out-dir",
            str(tmp_path),
        ],
        cwd=PYTHON,
        check=True,
    )
    (sdist,) = tmp_path.glob("*.tar.gz")
    with tarfile.open(sdist) as tf:
        names = tf.getnames()
    assert not [n for n in names if "/tests/corpus/.cache" in n]
    assert any(n.endswith("/src/pluginspector/__init__.py") for n in names)


@pytest.mark.skipif(
    shutil.which("uv") is None or shutil.which("git") is None, reason="needs uv and git"
)
def test_sdist_holds_exactly_the_files_git_holds(tmp_path: Path) -> None:
    """Same files as git: nothing tracked is dropped, nothing ignored is shipped."""
    subprocess.run(  # noqa: S603 - fixed arguments
        [
            str(shutil.which("uv")),
            "build",
            "--sdist",
            "--offline",
            "--quiet",
            "--out-dir",
            str(tmp_path),
        ],
        cwd=PYTHON,
        check=True,
    )
    (sdist,) = tmp_path.glob("*.tar.gz")
    with tarfile.open(sdist) as tf:
        top = tf.getnames()[0].split("/")[0]
        shipped = {
            m.name.removeprefix(f"{top}/")
            for m in tf.getmembers()
            if m.isfile() and not m.name.startswith(f"{top}/src/pluginspector/_shared/")
        }
    listed = subprocess.run(  # noqa: S603 - fixed arguments
        [str(shutil.which("git")), "ls-files", "--cached", "--others", "--exclude-standard", "."],
        cwd=PYTHON,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    tracked = {p for p in listed if (PYTHON / p).is_file()}
    # hatchling always adds PKG-INFO and the repository's .gitignore to an sdist.
    assert shipped - {"PKG-INFO", ".gitignore"} == tracked
