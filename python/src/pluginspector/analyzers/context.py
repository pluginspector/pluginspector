"""What an analyzer may look at besides the plugin model."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pluginspector.models import CompletenessIssue, Finding, Platform, Vulnerability
from pluginspector.reach.profiles import Profile
from pluginspector.rules.registry import Rule

if TYPE_CHECKING:
    from pluginspector.deps.age import Age
    from pluginspector.deps.collect import Collected


@dataclass
class AnalysisContext:
    root: Path
    rules: dict[str, Rule]
    profiles: dict[Platform, list[Profile]]
    read_text: Callable[[str], str | None]
    # Analyzers record what they could not analyze here; the scan adds it to completeness.
    issues: list[CompletenessIssue] = field(default_factory=list)
    # Per-plugin memo shared by analyzers (one context per plugin per scan).
    cache: dict[str, Any] = field(default_factory=dict)
    # The plugin's dependencies, collected once per plugin by the scan (or on first use).
    dependencies: Collected | None = None
    # Advisories per ``Dependency.key``, when the scan looked them up (``--online``/``--osv-db``).
    vulnerabilities: dict[str, list[Vulnerability]] = field(default_factory=dict)
    # When each package was first published, per (ecosystem, name) (``--online``).
    ages: dict[tuple[str, str], Age] = field(default_factory=dict)
    # Findings inside each dependency package, per ``Dependency.key`` (--inspect-dependencies).
    inspected: dict[str, list[Finding]] = field(default_factory=dict)
