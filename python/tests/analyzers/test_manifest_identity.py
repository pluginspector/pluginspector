from typing import Any

import pytest

from pluginspector.analyzers.manifest_identity import IdentityAnalyzer

CASES = [(r, p) for r in ("MF3", "MF4", "MF5", "MF7") for p in ("positive", "negative")]


@pytest.mark.parametrize(("rule_id", "polarity"), CASES)
def test_rule_fixture(scan_rule_fixture: Any, rule_id: str, polarity: str) -> None:
    _, findings = scan_rule_fixture(rule_id, polarity, [IdentityAnalyzer()])
    hits = [f for f in findings if f.rule_id == rule_id]
    if polarity == "positive":
        assert hits, f"{rule_id} did not fire"
    else:
        assert not hits, [f.message for f in hits]


def test_mf4_confidence(scan_rule_fixture: Any) -> None:
    _, findings = scan_rule_fixture("MF4", "positive", [IdentityAnalyzer()])
    assert [f.confidence for f in findings if f.rule_id == "MF4"] == [0.6]


def test_exact_known_name_not_typosquat(scan_rule_fixture: Any, tmp_path: Any) -> None:
    from pluginspector.analyzers.manifest_identity import typosquat_of

    assert typosquat_of("superpowers") is None
    assert typosquat_of("superpower") == "superpowers"
    assert typosquat_of("0penai") == "openai"
    assert typosquat_of("weather-tool") is None


def test_mf4_needs_a_source_to_contradict(scan_tree: Any) -> None:
    # Real case: vendor plugins with author set and no homepage/repository, scanned
    # from a local folder: nothing shows where they come from, so nothing contradicts.
    _, findings = scan_tree(
        {".claude-plugin/plugin.json": '{"name": "hookify", "author": {"name": "Anthropic"}}'},
        [IdentityAnalyzer()],
    )
    assert [f.message for f in findings if f.rule_id == "MF4"] == []


def test_mf4_git_source_off_vendor_domain_fires(scan_tree: Any) -> None:
    from pluginspector.analyzers.manifest_identity import _sources

    assert _sources({}, "git", "https://github.com/random/x.git") == [
        "https://github.com/random/x.git"
    ]
    assert _sources({}, "dir", "/home/me/plugin") == []


def test_mf4_claude_domains_are_anthropic() -> None:
    from pluginspector.analyzers.manifest_identity import VENDOR_DOMAINS, _on_vendor_domain

    assert _on_vendor_domain("https://code.claude.com/docs/x", VENDOR_DOMAINS["anthropic"])
    assert _on_vendor_domain("https://claude.com/cwc", VENDOR_DOMAINS["anthropic"])


def test_mf4_pages_hosting_is_not_a_vendor_claim(scan_tree: Any) -> None:
    # Real case: a homepage on mixpanel.github.io read as "names github".
    _, findings = scan_tree(
        {
            ".claude-plugin/plugin.json": (
                '{"name": "mixpanel-headless", "author": {"name": "Mixpanel"},'
                ' "homepage": "https://mixpanel.github.io/mixpanel-headless/",'
                ' "repository": "https://github.com/mixpanel/mixpanel-headless"}'
            )
        },
        [IdentityAnalyzer()],
    )
    assert [f.message for f in findings if f.rule_id == "MF4"] == []
