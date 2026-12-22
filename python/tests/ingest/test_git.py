import subprocess
from pathlib import Path
from typing import Any

import pytest

from pluginspector.ingest.errors import IngestError
from pluginspector.ingest.git import GIT_SAFE_CONFIG, clone, parse_git_spec

URL = "https://github.com/o/r"


class FakeRunner:
    def __init__(self) -> None:
        self.calls: list[tuple[list[str], dict[str, str]]] = []

    def __call__(self, argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append((argv, kw["env"]))
        return subprocess.CompletedProcess(argv, 0, stdout="a" * 40 + "\n", stderr="")

    def subcommands(self) -> list[str]:
        out = []
        for argv, _ in self.calls:
            rest = argv[1 + 2 * len(GIT_SAFE_CONFIG) :]
            if rest[0] == "-C":
                rest = rest[2:]
            out.append(rest[0])
        return out


def test_clone_uses_safe_flags(tmp_path: Path) -> None:
    fake = FakeRunner()
    clone(URL, None, tmp_path / "r", runner=fake)
    argv, env = fake.calls[0]
    for c in GIT_SAFE_CONFIG:
        assert argv[argv.index(c) - 1] == "-c"
    assert "--no-recurse-submodules" in argv
    assert argv.index("--") == argv.index(URL) - 1
    assert env["GIT_LFS_SKIP_SMUDGE"] == "1"
    assert "HOME" not in env


def test_branch_ref(tmp_path: Path) -> None:
    fake = FakeRunner()
    clone(URL, "v1.2", tmp_path / "r", runner=fake)
    argv = fake.calls[0][0]
    i = argv.index("--branch")
    assert argv[i + 1] == "v1.2"


def test_sha_ref_fetches_then_checks_out(tmp_path: Path) -> None:
    fake = FakeRunner()
    clone(URL, "b" * 40, tmp_path / "r", runner=fake)
    assert fake.subcommands() == ["clone", "fetch", "checkout", "rev-parse"]
    assert fake.calls[1][0][-1] == "b" * 40
    assert "--branch" not in fake.calls[0][0]


def test_provenance_sha(tmp_path: Path) -> None:
    p = clone(URL, None, tmp_path / "r", runner=FakeRunner())
    assert (p.kind, p.source, p.sha) == ("git", URL, "a" * 40)


@pytest.mark.parametrize(
    "spec", ["file:///tmp/x", "ext::sh -c id", "--upload-pack=x", "/local/path"]
)
def test_rejects_unsafe_specs(spec: str) -> None:
    with pytest.raises(IngestError):
        parse_git_spec(spec)


def test_parse_spec_splits_ref() -> None:
    assert parse_git_spec(URL + "#v1.2") == (URL, "v1.2")
    assert parse_git_spec("git@github.com:o/r.git") == ("git@github.com:o/r.git", None)


@pytest.mark.network
def test_real_clone_public_repo(tmp_path: Path) -> None:
    clone("https://github.com/anthropics/claude-plugins-official", None, tmp_path / "r")
    assert (tmp_path / "r" / ".git").is_dir()
