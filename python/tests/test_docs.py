"""The generated client and rule pages match the profiles and the rule catalog."""

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
GEN = REPO / "scripts" / "gen_docs.py"


def test_docs_up_to_date() -> None:
    r = subprocess.run(  # noqa: S603 - our own script, fixed arguments
        [sys.executable, str(GEN), "--check"], capture_output=True, text=True, check=False
    )
    assert r.returncode == 0, r.stdout + r.stderr


def test_every_rule_has_a_page() -> None:
    from pluginspector.rules.registry import load_rules

    for rule_id in load_rules():
        assert (REPO / "docs" / "rules" / f"{rule_id}.md").is_file(), rule_id


def test_every_profile_has_a_page() -> None:
    from pluginspector.reach.profiles import load_profiles

    for platform, profiles in load_profiles().items():
        for p in profiles:
            name = platform.value if p.variant == "default" else f"{platform.value}-{p.variant}"
            assert (REPO / "docs" / "clients" / f"{name}.md").is_file(), name


def test_every_rule_page_has_what_why_fix_and_example() -> None:
    from pluginspector.rules.registry import load_rules

    for rule_id, rule in load_rules().items():
        page = (REPO / "docs" / "rules" / f"{rule_id}.md").read_text(encoding="utf-8")
        assert rule.remediation.strip(), rule_id
        assert rule.rationale.strip() != rule.title.strip(), rule_id
        assert "## Example" in page, rule_id
        if (REPO / "python" / "tests" / "fixtures" / "rules" / rule_id).is_dir():
            assert f"tests/fixtures/rules/{rule_id}/positive" in page, rule_id


def test_rule_example_shows_the_flagged_lines() -> None:
    page = (REPO / "docs" / "rules" / "HK3.md").read_text(encoding="utf-8")
    example = page.split("## Example", 1)[1]
    assert "```" in example
    assert "curl" in example
