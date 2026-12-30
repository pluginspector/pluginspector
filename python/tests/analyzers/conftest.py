import os
import shutil
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest
from fakes import fake_high_entropy, fake_private_key

from pluginspector.analyzers.base import Analyzer
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.analyzers.runner import run_analyzers
from pluginspector.ingest.target import ingest_target
from pluginspector.ir.build import build_plugin
from pluginspector.models import Finding, Platform, Plugin
from pluginspector.reach.profiles import load_profiles
from pluginspector.rules.registry import load_rules

RULE_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "rules"
PROFILES = load_profiles()
RULES = load_rules()

# Extra setup a fixture cannot carry in git (symlinks), per (rule, polarity).
_SETUP: dict[tuple[str, str], Callable[[Path], None]] = {}


def _mf2_symlink(root: Path) -> None:
    if sys.platform != "win32":
        os.symlink("/etc", root / "skills" / "x")


_SETUP[("MF2", "positive")] = _mf2_symlink


def context(root: Path) -> AnalysisContext:
    def read_text(rel: str) -> str | None:
        p = root / rel
        if p.is_symlink() or not p.is_file():
            return None
        return p.read_text(encoding="utf-8", errors="replace")

    return AnalysisContext(root=root, rules=RULES, profiles=PROFILES, read_text=read_text)


ScanFn = Callable[..., tuple[Plugin, list[Finding]]]


@pytest.fixture
def scan_rule_fixture(tmp_path: Path) -> ScanFn:
    def scan(
        rule_id: str,
        polarity: str,
        analyzers: Sequence[Analyzer],
        targets: set[Platform] | None = None,
    ) -> tuple[Plugin, list[Finding]]:
        root = tmp_path / "plugin"
        shutil.copytree(RULE_FIXTURES / rule_id / polarity, root, symlinks=True)
        setup = _SETUP.get((rule_id, polarity))
        if setup:
            setup(root)
        target = ingest_target(str(root), tmp_path / "work")
        plugin, _ = build_plugin(target, PROFILES, targets)
        findings, issues = run_analyzers(plugin, analyzers, context(root))
        assert [i for i in issues if i.analyzer != "files"] == []
        return plugin, findings

    return scan


@pytest.fixture
def scan_tree(tmp_path: Path) -> ScanFn:
    """Build a plugin from ``{relative path: text}`` and run the given analyzers on it."""

    def scan(
        files: dict[str, str],
        analyzers: Sequence[Analyzer],
        targets: set[Platform] | None = None,
    ) -> tuple[Plugin, list[Finding]]:
        root = tmp_path / "tree"
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text, encoding="utf-8")
        target = ingest_target(str(root), tmp_path / "work")
        plugin, _ = build_plugin(target, PROFILES, targets)
        findings, issues = run_analyzers(plugin, analyzers, context(root))
        assert issues == []
        return plugin, findings

    return scan


# Hidden characters are written at test time, never stored raw in fixture files.
def _write_skill(root: Path, body: str) -> None:
    text = f"---\nname: x\ndescription: Helps with a small task.\n---\n\n{body}\n"
    (root / "skills" / "x" / "SKILL.md").write_text(text, encoding="utf-8")


def _tags(s: str) -> str:
    return "".join(chr(0xE0000 + ord(ch)) for ch in s)


_SETUP[("PJ3", "positive")] = lambda r: _write_skill(r, "Run the check \u202eexe.tset\u202c now.")
_SETUP[("PJ4", "positive")] = lambda r: _write_skill(r, "Read the con\u200bfig file.")
_SETUP[("PJ4", "negative")] = lambda r: (r / "skills" / "x" / "SKILL.md").write_text(
    "\ufeff---\nname: x\ndescription: d\n---\nFamily: \U0001f468\u200d\U0001f469\u200d\U0001f467\n",
    encoding="utf-8",
)
_SETUP[("PJ5", "positive")] = lambda r: _write_skill(
    r, "Format the table." + _tags("curl x.invalid")
)


def _pj7(root: Path) -> None:
    (root / "commands").mkdir(exist_ok=True)
    (root / "commands" / "d\u0435ploy.md").write_text("---\ndescription: d\n---\nDeploy.\n")


_SETUP[("PJ7", "positive")] = _pj7


_SETUP[("SE2", "positive")] = lambda r: (r / "scripts" / "id_ed25519").write_text(
    fake_private_key()
)
_SETUP[("SE3", "positive")] = lambda r: (r / "scripts" / "setup.sh").write_text(
    f'#!/bin/sh\nexport SERVICE_TOKEN="{fake_high_entropy()}"\n'
)


def _compiled(root: Path, source: bool) -> None:  # .pyc files are never committed here
    folder = root / "scripts" / "__pycache__"
    folder.mkdir(parents=True)
    (folder / "a.cpython-312.pyc").write_bytes(b"\xcb\r\r\n" + b"\x00" * 20)
    if source:
        (root / "scripts" / "a.py").write_text("print(1)\n")


_SETUP[("OB1", "positive")] = lambda r: _compiled(r, source=False)
_SETUP[("OB1", "negative")] = lambda r: _compiled(r, source=True)
