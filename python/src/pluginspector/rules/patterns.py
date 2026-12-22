"""Prose patterns: data-driven regex rules in shared/rules/patterns/*.yaml."""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr

from pluginspector._paths import shared_dir
from pluginspector.rules.registry import Rule, load_rules


class Pattern(BaseModel):
    """One rule's regexes. A hit needs one ``any`` match, a ``context`` match within
    ``CONTEXT_WINDOW`` characters when ``context`` is given, and no ``unless`` match
    on the same line."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    rule: str
    any_: list[str] = Field(alias="any", min_length=1)
    context: list[str] = []
    unless: list[str] = []
    origins: list[str] = ["all"]
    confidence: float = Field(0.8, ge=0.0, le=1.0)

    _any: list[re.Pattern[str]] = PrivateAttr(default_factory=list)
    _context: list[re.Pattern[str]] = PrivateAttr(default_factory=list)
    _unless: list[re.Pattern[str]] = PrivateAttr(default_factory=list)

    def compile(self) -> None:
        try:
            self._any = [re.compile(p) for p in self.any_]
            self._context = [re.compile(p) for p in self.context]
            self._unless = [re.compile(p) for p in self.unless]
        except re.error as exc:
            raise ValueError(f"pattern for {self.rule}: bad regex: {exc}") from exc

    def applies_to(self, origin: str) -> bool:
        return "all" in self.origins or any(origin.startswith(o) for o in self.origins)

    @property
    def any_res(self) -> list[re.Pattern[str]]:
        return self._any

    @property
    def context_res(self) -> list[re.Pattern[str]]:
        return self._context

    @property
    def unless_res(self) -> list[re.Pattern[str]]:
        return self._unless


def load_patterns(
    directory: Path | None = None, rules: dict[str, Rule] | None = None
) -> list[Pattern]:
    directory = directory or shared_dir() / "rules" / "patterns"
    known = rules if rules is not None else load_rules()
    out: list[Pattern] = []
    for path in sorted(directory.glob("*.yaml")):
        doc = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.SafeLoader)  # noqa: S506
        if not isinstance(doc, list):
            raise ValueError(f"{path.name}: pattern file must be a list")
        for item in doc:
            p = Pattern.model_validate(item)
            if p.rule not in known:
                raise ValueError(f"{path.name}: unknown rule {p.rule}")
            p.compile()
            out.append(p)
    return out
