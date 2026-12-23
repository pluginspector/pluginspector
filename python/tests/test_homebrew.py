"""scripts/gen_homebrew.py: the Homebrew formula is generated from uv.lock."""

import importlib.util
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
LOCK = REPO / "python" / "uv.lock"


def _gen() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "gen_homebrew", REPO / "scripts" / "gen_homebrew.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sdist(name: str, n: str) -> dict[str, Any]:
    return {"url": f"https://files.example.invalid/{name}-1.0.tar.gz", "hash": f"sha256:{n * 64}"}


FAKE_LOCK: dict[str, Any] = {
    "package": [
        {
            "name": "pluginspector",
            "version": "9.9.9",
            "source": {"editable": "."},
            "dependencies": [{"name": "zeta"}, {"name": "alpha"}],
            "dev-dependencies": {"dev": [{"name": "devonly"}]},
        },
        {"name": "zeta", "version": "1.0", "sdist": _sdist("zeta", "a")},
        {
            "name": "alpha",
            "version": "1.0",
            "sdist": _sdist("alpha", "b"),
            "dependencies": [{"name": "winonly", "marker": "sys_platform == 'win32'"}],
        },
        {"name": "devonly", "version": "1.0", "sdist": _sdist("devonly", "c")},
        {"name": "winonly", "version": "1.0", "sdist": _sdist("winonly", "d")},
    ]
}


def _resources(formula: str) -> list[tuple[str, str, str]]:
    return re.findall(
        r'resource "([^"]+)" do\n\s+url "([^"]+)"\n\s+sha256 "([0-9a-f]{64})"\n\s+end', formula
    )


def test_formula_from_lock() -> None:
    f = _gen().formula("9.9.9", "https://files.example.invalid/p.tar.gz", "e" * 64, FAKE_LOCK)
    assert "class Pluginspector < Formula" in f
    assert "include Language::Python::Virtualenv" in f
    assert 'license "Apache-2.0"' in f
    assert 'depends_on "python@3.12"' in f
    assert f'sha256 "{"e" * 64}"' in f
    assert _resources(f) == [
        ("alpha", "https://files.example.invalid/alpha-1.0.tar.gz", "b" * 64),
        ("zeta", "https://files.example.invalid/zeta-1.0.tar.gz", "a" * 64),
    ]
    assert "devonly" not in f
    assert "winonly" not in f
    assert "virtualenv_install_with_resources" in f
    assert "test do" in f
    assert 'pluginspector --version")' in f


def test_formula_from_real_lock() -> None:
    lock = tomllib.loads(LOCK.read_text(encoding="utf-8"))
    f = _gen().formula("1.0.0", "https://files.example.invalid/p.tar.gz", "e" * 64, lock)
    names = {n for n, _, _ in _resources(f)}
    for runtime in (
        "click",
        "jsonschema",
        "pydantic",
        "pydantic-core",
        "pyyaml",
        "rich",
        "tree-sitter",
        "yara-python",
        "rpds-py",
        "referencing",
    ):
        assert runtime in names, runtime
    for dev in ("pytest", "ruff", "mypy", "hypothesis", "mkdocs", "mcp", "anthropic"):
        assert dev not in names, dev
    assert 'depends_on "rust" => :build' in f
    assert 'depends_on "libyaml"' in f  # brew audit: the pyyaml resource needs it
    assert all(url.startswith("https://files.pythonhosted.org/") for _, url, _ in _resources(f))
    uv = shutil.which("uv")
    if uv:
        export = subprocess.run(  # noqa: S603 - fixed arguments
            [uv, "export", "--no-dev", "--frozen", "--no-hashes", "--no-emit-project"],
            capture_output=True,
            text=True,
            check=True,
            cwd=LOCK.parent,
        ).stdout
        expected = {
            re.split(r"[=; ]", line, maxsplit=1)[0]
            for line in export.splitlines()
            if line and not line.startswith(("#", " "))
        }
        assert names == expected


@pytest.mark.skipif(shutil.which("ruby") is None, reason="needs ruby")
def test_formula_ruby_syntax(tmp_path: Path) -> None:
    lock = tomllib.loads(LOCK.read_text(encoding="utf-8"))
    out = tmp_path / "pluginspector.rb"
    out.write_text(
        _gen().formula("1.0.0", "https://files.example.invalid/p.tar.gz", "e" * 64, lock),
        encoding="utf-8",
    )
    r = subprocess.run(  # noqa: S603 - fixed arguments
        ["ruby", "-c", str(out)],
        capture_output=True,
        text=True,
        check=False,  # noqa: S607
    )
    assert "Syntax OK" in r.stdout, r.stdout + r.stderr
