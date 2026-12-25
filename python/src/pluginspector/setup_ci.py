"""`pluginspector init`: write the CI files for the repository it is run in. Never overwrites."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from pluginspector._paths import shared_dir
from pluginspector.engine import ScanOptions, scan_target
from pluginspector.models import Report
from pluginspector.report.json_report import to_json

WORKFLOWS = ".github/workflows"
MARKETPLACES = (
    ".claude-plugin/marketplace.json",
    ".agents/plugins/marketplace.json",
    ".github/plugin/marketplace.json",
    "marketplace.json",
)
BASELINE = ".pluginspector-baseline.yaml"
APPROVED = "approved/pluginspector.json"


@dataclass
class Setup:
    marketplace: bool
    written: list[str] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)
    approved: Report | None = None


def is_marketplace(root: Path) -> bool:
    return any((root / m).is_file() for m in MARKETPLACES)


def set_up(root: Path, marketplace: bool | None = None) -> Setup:
    """The workflow for a plugin, or the intake workflows and first approval for a marketplace."""
    done = Setup(is_marketplace(root) if marketplace is None else marketplace)

    def write(rel: str, text: str) -> None:
        path = root / rel
        if path.exists() or path.is_symlink():
            done.kept.append(rel)
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        done.written.append(rel)

    def template(name: str) -> str:
        return (shared_dir() / "ci" / name).read_text(encoding="utf-8")

    if not done.marketplace:
        write(f"{WORKFLOWS}/pluginspector.yml", template("plugin.yml"))
        return done
    if not (root / APPROVED).exists():  # before anything is written, so it is not in the scan
        done.approved = scan_target(str(root), ScanOptions())
        done.approved.target = "."  # not this machine's path: the file is committed
        write(APPROVED, to_json(done.approved))
    else:
        done.kept.append(APPROVED)
    write(BASELINE, "version: 1\nentries: []\n")
    write(f"{WORKFLOWS}/pluginspector-intake.yml", template("marketplace-intake.yml"))
    write(f"{WORKFLOWS}/pluginspector-comment.yml", template("marketplace-comment.yml"))
    return done
