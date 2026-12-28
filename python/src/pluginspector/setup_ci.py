"""`pluginspector init`: write the CI files for the repository it is run in. Never overwrites."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from pluginspector import __version__
from pluginspector._paths import shared_dir
from pluginspector.engine import ScanOptions, scan_target
from pluginspector.models import Report
from pluginspector.report.json_report import to_json

WORKFLOWS = ".github/workflows"
MARKETPLACES = (
    ".claude-plugin/marketplace.json",
    ".agents/plugins/marketplace.json",
    ".github/plugin/marketplace.json",
    ".plugin/marketplace.json",
    "marketplace.json",
)
BASELINE = ".pluginspector-baseline.yaml"
APPROVED = "approved/pluginspector.json"
SYSTEMS = ("github", "gitlab", "pre-commit")
_GITLAB = """\
include:
  - remote: https://raw.githubusercontent.com/pluginspector/pluginspector/v{version}/ci/gitlab/pluginspector.gitlab-ci.yml

pluginspector:
  variables:
    PLUGINSPECTOR_ARGS: "{args}"
"""  # noqa: E501
_PRE_COMMIT = """\
repos:
  - repo: https://github.com/pluginspector/pluginspector
    rev: v{version}
    hooks:
      - id: pluginspector
        args: [{args}]
"""


@dataclass(frozen=True)
class Choices:
    fail_on: str = "high"
    online: bool = False
    fail_on_incomplete: bool | None = None  # None: as the template has it

    def options(self) -> list[str]:
        out = ["--fail-on", self.fail_on]
        if self.fail_on_incomplete:
            out.append("--fail-on-incomplete")
        return [*out, "--online"] if self.online else out


@dataclass
class Setup:
    marketplace: bool
    system: str = "github"
    written: list[str] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)
    # For a file that is there already and often holds other jobs: what to add to it by hand.
    add: dict[str, str] = field(default_factory=dict)
    approved: Report | None = None
    badge: str = ""  # Markdown for the README: the result of the last check on main


_BADGE = (
    "[![pluginspector](https://github.com/{repo}/actions/workflows/pluginspector.yml/badge.svg)]"
    "(https://github.com/pluginspector/pluginspector)"
)
_ORIGIN = re.compile(r'^\[remote "origin"\]\s*$(.*?)(?=^\[|\Z)', re.MULTILINE | re.DOTALL)
_GITHUB = re.compile(
    r"^\s*url\s*=\s*(?:https://(?:[^@/\s]+@)?github\.com/|(?:ssh://)?git@github\.com[:/])"
    r"([\w.-]+/[\w.-]+?)(?:\.git)?/?\s*$",
    re.MULTILINE,
)


def github_repo(root: Path) -> str | None:
    """``owner/name`` of the folder's origin on GitHub, read from .git/config: git is not run."""
    try:
        text = (root / ".git" / "config").read_text(encoding="utf-8", errors="replace")
    except OSError:  # no repository, or a worktree
        return None
    origin = _ORIGIN.search(text)
    url = _GITHUB.search(origin.group(1)) if origin else None
    return url.group(1) if url else None


def is_marketplace(root: Path) -> bool:
    return any((root / m).is_file() for m in MARKETPLACES)


def _workflow(name: str, choices: Choices) -> str:
    """A template of shared/ci with the choices filled in."""
    text = (shared_dir() / "ci" / name).read_text(encoding="utf-8")
    line = "          fail-on: high\n"
    if line not in text:
        return text
    new = f"          fail-on: {choices.fail_on}\n"
    strict = "          fail-on-incomplete: true\n"
    if choices.fail_on_incomplete is False:
        text = text.replace(strict, "")
    elif choices.fail_on_incomplete and strict not in text:
        new += strict
    if choices.online:
        new += "          args: --online # known vulnerabilities, new packages\n"
    return text.replace(line, new)


def set_up(
    root: Path,
    marketplace: bool | None = None,
    system: str = "github",
    choices: Choices | None = None,
) -> Setup:
    """The workflow for a plugin, or the intake workflows and first approval for a marketplace."""
    choices = choices or Choices()
    done = Setup(is_marketplace(root) if marketplace is None else marketplace, system)

    def write(rel: str, text: str) -> bool:
        path = root / rel
        if path.exists() or path.is_symlink():
            done.kept.append(rel)
            return False
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        done.written.append(rel)
        return True

    if system != "github":
        options = choices.options()
        if system == "gitlab":
            rel, text = (
                ".gitlab-ci.yml",
                _GITLAB.format(version=__version__, args=" ".join(options)),
            )
        else:
            args = ", ".join(f'"{o}"' for o in [".", *options])
            rel, text = (
                ".pre-commit-config.yaml",
                _PRE_COMMIT.format(version=__version__, args=args),
            )
        if not write(rel, text):
            done.add[rel] = text
        return done

    if not done.marketplace:
        write(f"{WORKFLOWS}/pluginspector.yml", _workflow("plugin.yml", choices))
        done.badge = _BADGE.format(repo=github_repo(root) or "OWNER/REPO")
        return done
    if not (root / APPROVED).exists():  # before anything is written, so it is not in the scan
        done.approved = scan_target(str(root), ScanOptions())
        done.approved.target = "."  # not this machine's path: the file is committed
        write(APPROVED, to_json(done.approved))
    else:
        done.kept.append(APPROVED)
    write(BASELINE, "version: 1\nentries: []\n")
    write(f"{WORKFLOWS}/pluginspector-intake.yml", _workflow("marketplace-intake.yml", choices))
    write(f"{WORKFLOWS}/pluginspector-comment.yml", _workflow("marketplace-comment.yml", choices))
    return done
