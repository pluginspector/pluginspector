"""False-positive budget on the public corpus (all assumed benign) and the Bob ⊇ Claude check."""

from collections import Counter
from pathlib import Path

import pytest

from pluginspector.engine import ScanOptions, scan_target
from pluginspector.ingest.errors import NoPluginFound
from pluginspector.models import Platform, PluginReport, Report, Severity, Verdict

from .conftest import REPOS

MAX_DNI_SHARE = 0.05
MAX_RULE_SHARE = 0.10  # a HIGH/CRITICAL rule live on more than this share of plugins is noise
FIXTURE_PLUGINS = sorted(
    p
    for p in (Path(__file__).resolve().parents[1] / "fixtures" / "plugins").iterdir()
    if p.is_dir()
)


def _plugins(reports: dict[str, Report | NoPluginFound]) -> list[PluginReport]:
    return [pr for r in reports.values() if isinstance(r, Report) for pr in r.plugins]


@pytest.mark.corpus
def test_fp_budget(corpus_reports: dict[str, Report | NoPluginFound]) -> None:
    plugins = _plugins(corpus_reports)
    assert plugins, "run `make corpus` first"
    dni = [pr for pr in plugins if pr.risk_assessment.verdict is Verdict.DO_NOT_INSTALL]
    rows = sorted(
        (
            (f.severity.rank * f.confidence, pr.plugin.name, f.rule_id, f.message[:90])
            for pr in dni
            for f in pr.findings
            if not f.inert
        ),
        reverse=True,
    )
    top = "\n".join(f"{name:28} {rule:5} {msg}" for _, name, rule, msg in rows[:20])
    share = len(dni) / len(plugins)
    assert share < MAX_DNI_SHARE, f"{len(dni)}/{len(plugins)} DO NOT INSTALL\n{top}"

    hits: Counter[str] = Counter()
    for pr in plugins:
        serious = {
            f.rule_id
            for f in pr.findings
            if not f.inert and f.severity in (Severity.HIGH, Severity.CRITICAL)
        }
        hits.update(serious)
    noisy = {r: n for r, n in hits.items() if n / len(plugins) > MAX_RULE_SHARE}
    assert not noisy, f"rules live at HIGH/CRITICAL on >10% of {len(plugins)} plugins: {noisy}"


def _rules(path: Path, platform: Platform) -> dict[str, set[str]]:
    report = scan_target(str(path), ScanOptions(platforms={platform}, max_plugins=1000))
    return {pr.plugin.name: {f.rule_id for f in pr.findings} for pr in report.plugins}


def _claude_targets() -> list[Path]:
    corpus = [r for r in REPOS if r.name == "anthropics__claude-plugins-official"]
    fixtures = [p for p in FIXTURE_PLUGINS if (p / ".claude-plugin").is_dir()]
    return fixtures + corpus


@pytest.mark.corpus
@pytest.mark.parametrize("path", _claude_targets(), ids=lambda p: p.name)
def test_bob_findings_superset_of_claude(path: Path) -> None:
    claude, bob = _rules(path, Platform.CLAUDE), _rules(path, Platform.BOB)
    gaps = {
        name: sorted(rules - bob.get(name, set()))
        for name, rules in claude.items()
        if rules - bob.get(name, set())
    }
    assert not gaps, gaps
