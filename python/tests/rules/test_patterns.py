from pathlib import Path

import pytest

from pluginspector.rules.patterns import load_patterns
from pluginspector.rules.registry import load_rules


def test_load_patterns_all_rules_known() -> None:
    rules = load_rules()
    patterns = load_patterns()
    assert patterns
    assert {p.rule for p in patterns} <= set(rules)
    # every active prose rule has at least one pattern
    prose_ids = {"PJ1", "PJ8", "JB1", "JB2", "EX1", "EX2", "EX3", "PV1", "AY1", "AY2", "SL1"}
    prose_ids |= {"MM1", "TU1", "RG1", "RG2", "RG3", "TG1", "OU1"}
    assert prose_ids <= {p.rule for p in patterns}


def test_bad_regex_rejected(tmp_path: Path) -> None:
    (tmp_path / "XX.yaml").write_text("- rule: PJ1\n  any: ['(']\n", encoding="utf-8")
    with pytest.raises(ValueError, match="PJ1"):
        load_patterns(tmp_path)


def test_unknown_rule_rejected(tmp_path: Path) -> None:
    (tmp_path / "XX.yaml").write_text("- rule: ZZ9\n  any: ['x']\n", encoding="utf-8")
    with pytest.raises(ValueError, match="ZZ9"):
        load_patterns(tmp_path)
