"""What an analyzer may look at besides the plugin model."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pluginspector.models import CompletenessIssue, Platform
from pluginspector.reach.profiles import Profile
from pluginspector.rules.registry import Rule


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
