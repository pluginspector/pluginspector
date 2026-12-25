"""Checks over code that are only data: shared/rules/code/*.yaml."""

from __future__ import annotations

import re
from functools import cache
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr

from pluginspector._paths import shared_dir
from pluginspector.models import Severity
from pluginspector.rules.registry import load_rules


class Behavior(BaseModel):
    """One habit of code. See the head of shared/rules/code/behavior.yaml for each field."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    rule: str
    any_: list[str] = Field(alias="any", min_length=1)
    file: list[str] = []
    unless: list[str] = []
    network: bool = False
    runs: Literal["auto", "any"] = "any"
    confidence: float = Field(ge=0.0, le=1.0)
    on_demand: float = Field(0.5, ge=0.0, le=1.0)
    on_demand_severity: Severity | None = None

    _any: list[re.Pattern[str]] = PrivateAttr(default_factory=list)
    _file: list[re.Pattern[str]] = PrivateAttr(default_factory=list)
    _unless: list[re.Pattern[str]] = PrivateAttr(default_factory=list)

    def model_post_init(self, _context: object) -> None:
        self._any = [re.compile(p, re.MULTILINE) for p in self.any_]
        self._file = [re.compile(p, re.MULTILINE) for p in self.file]
        self._unless = [re.compile(p) for p in self.unless]

    def lines(self, code: list[str], text: str) -> list[int]:
        """1-based numbers of the lines that show the habit, when the file fits."""
        if not any(rx.search(text) for rx in self._any):
            return []
        if not all(rx.search(text) for rx in self._file):
            return []
        return [
            i
            for i, line in enumerate(code, 1)
            if any(rx.search(line) for rx in self._any)
            and not any(rx.search(line) for rx in self._unless)
        ]


@cache
def load_behaviors() -> tuple[Behavior, ...]:
    known = load_rules()
    out: list[Behavior] = []
    for path in sorted((shared_dir() / "rules" / "code").glob("*.yaml")):
        for item in yaml.safe_load(path.read_text(encoding="utf-8")):
            b = Behavior.model_validate(item)
            if b.rule not in known:
                raise ValueError(f"{path.name}: unknown rule {b.rule}")
            out.append(b)
    return tuple(out)
