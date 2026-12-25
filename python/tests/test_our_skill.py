"""skills/: what `npx skills add pluginspector/pluginspector` installs."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from pluginspector import scan
from pluginspector.cli import main
from pluginspector.models import Platform, Verdict

REPO = Path(__file__).resolve().parents[2]
SKILLS = REPO / "skills"
SKILL = SKILLS / "plugin-security-scan" / "SKILL.md"
TEXT = SKILL.read_text(encoding="utf-8")


def test_frontmatter_is_what_the_directories_ask_for() -> None:
    assert [p.name for p in SKILLS.iterdir()] == ["plugin-security-scan"]
    fm = yaml.safe_load(TEXT.split("---\n")[1])
    assert fm["name"] == SKILL.parent.name
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", fm["name"])
    assert 0 < len(fm["description"]) <= 1024
    assert fm["license"] == "Apache-2.0"
    assert len(TEXT.splitlines()) < 200


@pytest.mark.parametrize("platform", [p.value for p in Platform])
def test_our_own_scan_calls_it_safe(platform: str) -> None:
    [pr] = scan(str(SKILL.parent), platforms=[platform]).plugins
    assert pr.risk_assessment.verdict == Verdict.SAFE
    assert [f.rule_id for f in pr.findings] == []


def test_the_commands_in_it_exist() -> None:
    blocks = re.findall(r"pluginspector@[\d.]+ (\w+)", TEXT)
    assert set(blocks) == {"scan", "rules", "init"}
    assert set(blocks) | {"inventory"} <= set(main.commands)
    help_text = CliRunner().invoke(main, ["scan", "--help"]).output
    for option in ("--platform", "--online"):
        assert option in TEXT and option in help_text
    assert CliRunner().invoke(main, ["rules", "explain", "HK3"]).exit_code == 0


def test_every_version_in_it_is_pinned() -> None:
    from pluginspector import __version__

    assert re.findall(r"(?:npx -y|uvx) pluginspector(?!@)", TEXT) == []
    assert set(re.findall(r"pluginspector@([\d.]+\d)", TEXT)) == {__version__}
    assert yaml.safe_load(TEXT.split("---\n")[1])["metadata"]["version"] == __version__
