"""Load and validate the rule catalog."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, field_validator

from pluginspector._paths import shared_dir
from pluginspector.models import ComponentKind, Platform, Severity

RULE_ID = re.compile(r"^[A-Z]{2}\d+$")


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    title: str
    category: str
    severity: Severity
    status: Literal["active", "planned"]
    platforms: list[Platform] | Literal["all"]
    component_kinds: list[ComponentKind] | Literal["all"]
    rationale: str
    remediation: str
    owasp: list[str]
    references: list[str]

    @field_validator("id")
    @classmethod
    def _id_pattern(cls, v: str) -> str:
        if not RULE_ID.match(v):
            raise ValueError(f"rule id {v!r} must match {RULE_ID.pattern}")
        return v


def load_rules(path: Path | None = None) -> dict[str, Rule]:
    path = path or shared_dir() / "rules" / "catalog.yaml"
    doc = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.SafeLoader)  # noqa: S506
    if not isinstance(doc, list):
        raise ValueError("rule catalog must be a list")
    rules: dict[str, Rule] = {}
    for item in doc:
        rule = Rule.model_validate(item)
        if rule.id in rules:
            raise ValueError(f"duplicate rule id {rule.id}")
        rules[rule.id] = rule
    return rules
