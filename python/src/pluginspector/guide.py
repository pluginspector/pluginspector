"""`pluginspector setup`: shows everything that can be turned on, then asks, one step at a time.

Nothing is written before the last question. It installs nothing, runs no other program and
contacts no server; what still has to be done by hand is said, with the exact command.
"""

from __future__ import annotations

import shutil
import sys
import textwrap
from pathlib import Path
from typing import Any

import click

from pluginspector.features import (
    AS_GROUP,
    CLIENTS,
    GROUP_NOTES,
    MCP_COMMAND,
    NOTHING,
    Machine,
    features,
    provider_command,
    provider_missing,
    provider_title,
    snapshot_missing,
)
from pluginspector.ingest.errors import IngestError
from pluginspector.llm.config import load_providers
from pluginspector.models import Platform
from pluginspector.report.explain import tally
from pluginspector.settings import as_options, save_settings, settings_path
from pluginspector.setup_ci import SYSTEMS, Choices, Setup, is_marketplace, set_up

_WIDTH = 88
_STEPS = 8


def interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _width() -> int:
    return min(shutil.get_terminal_size().columns, _WIDTH)


def say(text: str = "", indent: int = 0, hang: int = 0) -> None:
    if not text:
        click.echo()
        return
    click.echo(
        textwrap.fill(
            text,
            max(_width(), 40),
            initial_indent=" " * indent,
            subsequent_indent=" " * (indent + hang),
            break_long_words=False,
            break_on_hyphens=False,
        )
    )


# --- the list ------------------------------------------------------------------------------
_COLOR = {"on": "green", "ready": "cyan", "needs": "yellow"}


def show_list(machine: Machine) -> None:
    items = [(f, f.state(machine)) for f in features()]
    count = {k: sum(s.kind == k for _, s in items) for k in _COLOR}
    say(
        f"{len(items)} things you can use: {count['on']} on, {count['ready']} ready, "
        f"{count['needs']} need something first. Nothing leaves your computer unless it says so."
    )
    group = ""
    for f, state in items:
        if f.group != group:
            group = f.group
            click.echo()
            click.secho(group, bold=True)
            if note := GROUP_NOTES.get(group):
                say(note, 2)
        label = {"on": "on", "ready": "ready", "needs": "needs"}[state.kind]
        click.echo()
        click.echo(f"  {click.style(f'{label:<6}', fg=_COLOR[state.kind])}  ", nl=False)
        click.secho(f.title, bold=True)
        if state.note:
            say(("Missing: " if state.kind == "needs" else "Now: ") + state.note, 10)
        if f.what:
            say(f.what, 10)
        if f.needs != "Nothing.":
            say(f"Needs: {f.needs}", 10, 7)
        if f.sends not in (NOTHING, AS_GROUP):
            say(f"Sends: {f.sends}.", 10, 7)
        # A command is never wrapped, so it can be copied.
        click.echo(" " * 10 + click.style(f.use, dim=True))


# --- the questions -------------------------------------------------------------------------
def _step(n: int, title: str) -> None:
    click.echo()
    click.secho(f"{n} of {_STEPS}  {title}", bold=True)


def _pick(options: list[str], default: int) -> int:
    for i, text in enumerate(options, 1):
        say(f"{i}. {text}", 3, 3)
    choice: int = click.prompt(
        "   Your choice", type=click.IntRange(1, len(options)), default=default
    )
    return choice


def _ask_clients(machine: Machine, new: dict[str, Any]) -> None:
    _step(1, "Which AI clients do you use?")
    found = machine.clients()
    say("A plugin can be safe in one client and risky in another.", 3)
    if found:
        say(f"Found here: {', '.join(found)}.", 3)
    say(f"Type names with commas: {', '.join(CLIENTS)}. Or `any`, to let each plugin decide.", 3)
    known = {p.value for p in Platform}
    while True:
        raw = click.prompt("   Clients", default=new.get("platform") or ",".join(found) or "any")
        names = [n.strip().lower() for n in raw.split(",") if n.strip()]
        wrong = [n for n in names if n not in known]
        if names == ["any"]:
            new.pop("platform", None)
            return
        if names and not wrong:
            new["platform"] = ",".join(dict.fromkeys(names))
            return
        say(f"Not a client: {', '.join(wrong) or raw}", 3)


def _ask_strictness(new: dict[str, Any]) -> None:
    _step(2, "When should a scan fail?")
    levels = [None, "high", "medium"]
    now = new.get("fail-on")
    choice = _pick(
        [
            "Only when the verdict is DO NOT INSTALL",
            "Also on any high finding (good for teams)",
            "Also on any medium finding (strict, expect more to read)",
        ],
        levels.index(now) + 1 if now in levels else 1,
    )
    new["fail-on"] = levels[choice - 1]
    new["fail-on-incomplete"] = click.confirm(
        "   Fail too when part of a plugin could not be read?",
        default=bool(new.get("fail-on-incomplete")),
    )


def _ask_packages(new: dict[str, Any]) -> None:
    _step(3, "Look for known vulnerabilities in a plugin's packages?")
    now = 3 if new.get("osv-db") else 2 if new.get("online") else 1
    choice = _pick(
        [
            "No. Nothing leaves your computer",
            "Yes, online. Needs internet; sends package names and versions to OSV.dev, "
            "npm and PyPI",
            "Yes, without internet. Needs a downloaded copy of the database",
        ],
        now,
    )
    new["online"], deep = choice == 2, False
    if choice != 3:
        new.pop("osv-db", None)
    else:
        say(
            "The copy is a folder with npm/all.zip and PyPI/all.zip, from "
            "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip and .../PyPI/all.zip",
            3,
        )
        folder = click.prompt("   Folder", default=new.get("osv-db") or "~/osv")
        if missing := snapshot_missing(folder):
            say(f"Not turned on: {missing}. Download it, then run setup again.", 3)
            new.pop("osv-db", None)
        else:
            new["osv-db"] = str(Path(folder).expanduser().resolve())
    if choice == 2:
        deep = click.confirm(
            "   Also download the packages and scan their code? Slower; they are never run",
            default=bool(new.get("inspect-dependencies")),
        )
    new["inspect-dependencies"] = deep


def _ask_review(machine: Machine) -> str | None:
    _step(4, "A second opinion from an AI model?")
    say(
        "It reviews the findings and checks that the plugin does what it says. It sends plugin "
        "text, with secrets masked, to the service you pick.",
        3,
    )
    specs = sorted(load_providers().values(), key=lambda p: bool(provider_missing(p, machine)))
    rows = ["No"]
    for spec in specs:
        missing = provider_missing(spec, machine)
        rows.append(
            f"{provider_title(spec.name)}: " + (f"not ready ({missing})" if missing else "ready")
        )
    choice = _pick(rows, 1)
    if choice == 1:
        return None
    say(
        "This is never switched on by itself, because it sends text away. You ask for it on the "
        "scans where you want it; the command comes at the end.",
        3,
    )
    return specs[choice - 2].name


def _ask_details(new: dict[str, Any]) -> None:
    _step(5, "How much should a scan show?")
    choice = _pick(
        ["The verdict, the main problems and how to fix them", "Every finding, one line each"],
        2 if new.get("details") else 1,
    )
    new["details"] = choice == 2


def _ask_pipeline(folder: Path, new: dict[str, Any]) -> tuple[str, bool, Choices] | None:
    _step(6, "Check this repository automatically?")
    market = is_marketplace(folder)
    kind = "marketplace" if market else "plugin"
    say(f"Folder: {folder.resolve()} (looks like a {kind} repository)", 3)
    choice = _pick(
        [
            "No",
            "GitHub: every pull request gets a check and a comment. Needs GitHub Actions",
            "GitLab: every pipeline scans. Needs a runner that can use containers",
            "Before every commit, on your computer. Needs the pre-commit program",
        ],
        1,
    )
    if choice == 1:
        return None
    system = SYSTEMS[choice - 2]
    if system == "github":
        market = click.confirm("   Does it hold a marketplace?", default=market)
    level = click.prompt(
        "   Fail from which level",
        type=click.Choice(["low", "medium", "high", "critical"]),
        default=new.get("fail-on") or "high",
    )
    online = click.confirm(
        "   Look up known vulnerabilities there? Sends package names and versions to OSV.dev, "
        "npm and PyPI",
        default=True,
    )
    strict = click.confirm("   Fail when part of a plugin could not be read?", default=True)
    return system, market, Choices(level, online, strict)


def _ask_assistant(machine: Machine) -> bool:
    _step(7, "Let your AI assistant check plugins by itself?")
    say(
        "It gets a tool to scan a plugin before it installs one. Needs Node.js"
        + ("." if machine.which("npx") else ", which is not installed here."),
        3,
    )
    return click.confirm("   Show me how to add it?", default=False)


def _pipeline_result(done: Setup) -> None:
    for rel in done.written:
        say(f"wrote  {rel}", 2)
    for rel in done.kept:
        say(f"kept   {rel} (already there)", 2)


Step = tuple[str, str]  # what to do, and the command for it or ""


def pipeline_next(done: Setup) -> list[Step]:
    """What is left to do by hand after the CI files are written."""
    if done.add:
        ((rel, text),) = done.add.items()
        return [(f"{rel} was there already. Add this to it:", text)]
    if done.system == "pre-commit":
        return [("Turn it on, then commit the file:", "pre-commit install")]
    if done.system == "gitlab":
        return [("Commit the file. The next pipeline scans the repository.", "")]
    if not done.marketplace:
        own = " (put your own names for OWNER/REPO)" if "/OWNER/REPO/" in done.badge else ""
        return [
            ("Commit the file. The next pull request gets a report.", ""),
            (f"If you like, show the result in your README{own}:", done.badge),
        ]
    steps = []
    if done.approved is not None:
        text = (
            f"This approves what is here now ({tally(done.approved)}). Read it before you commit:"
        )
        steps.append((text, "pluginspector ."))
    return [
        *steps,
        ("Commit these files to your main branch.", ""),
        (
            "Make the `intake` check required for merging, and require a review for changes to "
            ".github/, approved/ and .pluginspector-baseline.yaml.",
            "",
        ),
    ]


def print_next(steps: list[Step]) -> None:
    say("Next:")
    for i, (text, command) in enumerate(steps, 1):
        say(f"{i}. {text}", 2, 3)
        if command:  # on its own line and never wrapped, so it can be copied
            click.echo(textwrap.indent(command.rstrip("\n"), "       "))


def run_guide(machine: Machine, folder: Path, path: Path | None = None) -> None:
    path = path or settings_path(machine.env)
    new = dict(machine.settings)
    say("This sets up PluginSpector for you. Press Enter to keep the suggested answer.")
    say(
        "Nothing is changed before the last question. For the full list of what you can use, "
        "run `pluginspector setup --list`."
    )

    _ask_clients(machine, new)
    _ask_strictness(new)
    _ask_packages(new)
    provider = _ask_review(machine)
    _ask_details(new)
    pipeline = _ask_pipeline(folder, new)
    assistant = _ask_assistant(machine)

    _step(8, "Save this?")
    new = {k: v for k, v in new.items() if v}
    say(f"Every scan will use: {as_options(new) or 'the standard settings'}", 3)
    say(f"Saved in {path}", 3)
    if pipeline:
        system, market, _ = pipeline
        what = f"{'marketplace' if market else 'plugin'} files for GitHub"
        say(f"New files here: {what if system == 'github' else f'one file for {system}'}", 3)
    if not click.confirm("   Go ahead?", default=True):
        say("Nothing was changed.")
        return
    click.echo()
    save_settings(new, path)
    say(f"wrote  {path}", 2)
    steps: list[Step] = [("Scan a plugin:", "pluginspector ./my-plugin")]
    if pipeline:
        system, market, choices = pipeline
        try:
            done = set_up(folder, market, system, choices)
        except IngestError as exc:
            steps.append((f"The pipeline is not set up: {exc}", ""))
        else:
            _pipeline_result(done)
            steps += pipeline_next(done)
    if provider:
        missing = provider_missing(load_providers()[provider], machine)
        first = f" First: {missing}." if missing else ""
        steps.append((f"Scan with the AI review.{first}", provider_command(provider)))
    if assistant:
        if machine.which("claude"):
            command = f"claude mcp add pluginspector -- {MCP_COMMAND}"
            steps.append(("Add it to Claude Code:", command))
        steps.append(("Any other assistant: add an MCP server with this command:", MCP_COMMAND))
    click.echo()
    print_next(steps)
    say()
    say("Started this with uvx or npx? Put the same word before the pluginspector commands.")
    say("Everything else you can use, and what each needs: pluginspector setup --list")
