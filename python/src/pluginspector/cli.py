"""Command-line entry point."""

from __future__ import annotations

import io
import os
import shutil
import sys
import textwrap
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import click
from rich.console import Console

from pluginspector import __version__, guide
from pluginspector.engine import ScanOptions, scan_target
from pluginspector.exit import EXIT_ERROR, Gates, exit_code
from pluginspector.features import Machine
from pluginspector.ingest.errors import IngestError
from pluginspector.ingest.limits import IngestLimits
from pluginspector.llm.config import options_from_cli
from pluginspector.models import Platform, Report, Severity
from pluginspector.report.agent import to_agent
from pluginspector.report.aibom import to_aibom
from pluginspector.report.html import to_html
from pluginspector.report.json_report import to_json
from pluginspector.report.markdown import to_markdown
from pluginspector.report.sanitize import clean
from pluginspector.report.sarif import to_sarif
from pluginspector.report.terminal import render_terminal
from pluginspector.settings import (
    OFF,
    SettingsError,
    as_defaults,
    as_options,
    load_settings,
    settings_path,
)
from pluginspector.setup_ci import SYSTEMS, Choices, set_up

FORMATS = ("terminal", "json", "markdown", "sarif", "html", "aibom", "agent")
_TEXT_FORMATS = {  # markdown and agent also say whether the check passed
    "json": to_json,
    "sarif": to_sarif,
    "html": to_html,
    "aibom": to_aibom,
}


def parse_platforms(value: str | None) -> set[Platform] | None:
    if not value:
        return None
    out: set[Platform] = set()
    for raw in value.split(","):
        name = raw.strip().lower()
        try:
            out.add(Platform(name))
        except ValueError:
            choices = ", ".join(p.value for p in Platform)
            raise click.BadParameter(f"unknown platform {name!r} (choose from {choices})") from None
    return out


def _platforms_cb(ctx: click.Context, param: click.Parameter, value: str | None) -> Any:
    return parse_platforms(value)


def _reports_cb(ctx: click.Context, param: click.Parameter, value: tuple[str, ...]) -> Any:
    out: list[tuple[str, Path]] = []
    for item in value:
        fmt, sep, path = item.partition("=")
        if not sep or fmt not in FORMATS or not path:
            raise click.BadParameter(f"expected FMT=PATH with FMT in {', '.join(FORMATS)}: {item}")
        out.append((fmt, Path(path)))
    return out


def output_options[F: Callable[..., Any]](f: F) -> F:
    for deco in reversed(
        [
            click.option(
                "--format",
                "fmt",
                type=click.Choice(FORMATS),
                default="terminal",
                help="Print the result in this format.",
            ),
            click.option(
                "--output",
                type=click.Path(dir_okay=False, path_type=Path),
                help="Write the result to a file instead of the screen.",
            ),
            click.option(
                "--report",
                "reports",
                multiple=True,
                callback=_reports_cb,
                metavar="FMT=PATH",
                help="Also save a report, such as html=report.html. Repeatable.",
            ),
        ]
    ):
        f = deco(f)
    return f


def gate_options[F: Callable[..., Any]](f: F) -> F:
    for deco in reversed(
        [
            click.option(
                "--fail-on",
                type=click.Choice([s.value for s in Severity]),
                help="Exit 1 if any active finding is at or above this severity.",
            ),
            click.option(
                "--fail-on-incomplete",
                is_flag=True,
                help="Exit 1 if any part of a plugin could not be read.",
            ),
            click.option(
                "--min-coverage",
                type=click.FloatRange(0.0, 1.0),
                help="Exit 1 if less than this share of the files was read.",
            ),
        ]
    ):
        f = deco(f)
    return f


def _render(
    report: Report, fmt: str, dest: Path | None, gates: Gates, details: bool = False
) -> None:
    if fmt != "terminal":
        gated = {"markdown": to_markdown, "agent": to_agent}.get(fmt)
        text = gated(report, gates) if gated else _TEXT_FORMATS[fmt](report)
        if dest is None:
            click.echo(text, nl=False)
        else:
            dest.write_text(text, encoding="utf-8")
        return
    if dest is None:
        console = Console(highlight=False, soft_wrap=True)
        render_terminal(report, console, details=details, gates=gates)
    else:
        with dest.open("w", encoding="utf-8") as fh:
            console = Console(file=fh, color_system=None, width=120)
            render_terminal(report, console, details=details, gates=gates)


def emit(
    report: Report,
    fmt: str,
    output: Path | None,
    reports: list[tuple[str, Path]],
    fail_on: str | None,
    fail_on_incomplete: bool,
    min_coverage: float | None,
    details: bool = False,
) -> None:
    gates = Gates(
        fail_on=Severity(fail_on) if fail_on else None,
        fail_on_incomplete=fail_on_incomplete,
        min_coverage=min_coverage,
    )
    _render(report, fmt, output, gates, details)
    for extra_fmt, path in reports:
        _render(report, extra_fmt, path, gates, details)
    sys.exit(exit_code(report, gates))


def fail(message: str) -> None:
    # Messages can carry untrusted text: git's stderr from a remote, archive or file names.
    click.echo(f"pluginspector: {clean(message)}", err=True)
    sys.exit(EXIT_ERROR)


class _Main(click.Group):
    """`pluginspector ./my-plugin` is `pluginspector scan ./my-plugin`."""

    def resolve_command(
        self, ctx: click.Context, args: list[str]
    ) -> tuple[str | None, click.Command | None, list[str]]:
        name = args[0]
        # A mistyped command stays an error: only what can be a target is taken for one.
        if self.get_command(ctx, name) is None and (
            any(c in name for c in "/\\:.") or Path(name).exists()
        ):
            args = ["scan", *args]
        return super().resolve_command(ctx, args)

    def format_epilog(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        _examples(
            formatter,
            ("pluginspector ./my-plugin", "scan a folder"),
            ("pluginspector https://github.com/owner/repo", "scan a repository"),
            ("pluginspector inventory", "scan what is already installed"),
            ("pluginspector setup", "choose what to turn on, step by step"),
            ("pluginspector init", "check every pull request on GitHub"),
        )


def _examples(formatter: click.HelpFormatter, *rows: tuple[str, str]) -> None:
    with formatter.section("Examples"):
        formatter.write_dl(rows)


_BASICS = ("--platform", "--fail-on", "--details", "--report", "--help")
_LLM = "--llm-"


class _Scan(click.Command):
    """The few options most scans need first, the rest by subject."""

    def format_options(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        _examples(
            formatter,
            ("pluginspector scan ./my-plugin", "verdict, problems and fixes"),
            ("pluginspector scan . --fail-on high", "for CI: exit 1 on a high finding"),
            ("pluginspector scan . --report html=report.html", "also save a page to share"),
        )
        groups: dict[str, list[tuple[str, str]]] = {
            "Options": [],
            "More options": [],
            "AI review (off by default)": [],
        }
        for param in self.get_params(ctx):
            record = param.get_help_record(ctx)
            if record is None or isinstance(param, click.Argument):
                continue
            if any(o in _BASICS for o in param.opts):
                title = "Options"
            elif any(o.startswith(_LLM) or o == "--no-llm" for o in param.opts):
                title = "AI review (off by default)"
            else:
                title = "More options"
            groups[title].append(record)
        for title, records in groups.items():
            with formatter.section(title):
                formatter.write_dl(records)


@click.group(cls=_Main)
@click.version_option(__version__, prog_name="pluginspector", message="%(prog)s %(version)s")
@click.option(
    "--setup",
    is_flag=True,
    is_eager=True,
    expose_value=False,
    callback=lambda ctx, param, value: _setup_option(ctx, value),
    help="Same as the setup command: choose what to turn on.",
)
@click.option(
    "--no-settings",
    is_flag=True,
    envvar=OFF,
    help="Ignore the choices saved by setup.",
)
@click.pass_context
def main(ctx: click.Context, no_settings: bool) -> None:
    """Know what an AI agent plugin will do before you install it."""
    # An old Windows console or a pipe may not have every sign: show "?" rather than crash.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper) and stream.errors == "strict":
            stream.reconfigure(errors="replace")
    if os.environ.get("NO_COLOR"):
        ctx.color = False
    if ctx.invoked_subcommand == "scan" and not no_settings:
        try:
            saved = load_settings()
        except SettingsError as exc:
            fail(f"{exc}. Fix it, or start again with `pluginspector setup --reset`")
            return
        if saved:
            ctx.default_map = {"scan": as_defaults(saved)}
            # On stderr, in every format: a scan must not differ from another without saying so.
            click.echo(
                f"Using your settings: {as_options(saved)} (see: pluginspector setup)", err=True
            )


def _setup_option(ctx: click.Context, value: bool) -> None:
    if value and not ctx.resilient_parsing:
        ctx.invoke(setup)
        ctx.exit()


@main.command(cls=_Scan)
@click.argument("target")
@click.option(
    "--platform",
    "platforms",
    callback=_platforms_cb,
    metavar="LIST",
    help="Target clients, comma-separated: claude, bob, codex, copilot, gemini, portable.",
)
@click.option("--details", is_flag=True, help="Show everything the scan found, minor points too.")
@output_options
@click.option("--recursive", is_flag=True, help="Treat each subdirectory as one plugin.")
@click.option(
    "--max-plugins",
    type=click.IntRange(min=1),
    default=100,
    show_default=True,
    help="Stop after this many plugins.",
)
@click.option("--exclude", multiple=True, metavar="GLOB", help="Skip matching paths. Repeatable.")
@click.option(
    "--jobs",
    type=click.IntRange(1, 32),
    default=1,
    show_default=True,
    help="Scan the plugins of a --recursive folder or marketplace in N worker processes.",
)
@gate_options
@click.option("--follow-sources", is_flag=True, help="Clone remote marketplace sources.")
@click.option(
    "--follow-links",
    is_flag=True,
    help="Fetch and scan the files and repositories the plugin tells the agent to use "
    "(GitHub, GitLab and Bitbucket only).",
)
@click.option(
    "--online",
    is_flag=True,
    help="Look packages up in OSV.dev, npm and PyPI (sends names and versions only).",
)
@click.option(
    "--osv-db",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    envvar="PLUGINSPECTOR_OSV_DB_PATH",
    help="Offline OSV snapshot folder (npm/all.zip, PyPI/all.zip); used instead of OSV.dev.",
)
@click.option(
    "--inspect-dependencies",
    is_flag=True,
    help="Download pinned dependencies and analyze their code in an isolated process "
    "(implies --online).",
)
@click.option("--no-llm", is_flag=True, help="Skip the LLM stage (the default).")
@click.option(
    "--llm-provider",
    metavar="NAME",
    help="Review findings with this LLM (off by default): anthropic, openai, gemini, watsonx, "
    "openai-compatible, ollama, claude-cli, codex-cli, gemini-cli, copilot-cli, bob-cli.",
)
@click.option("--llm-model", metavar="NAME", help="Model to use instead of the provider default.")
@click.option("--llm-base-url", metavar="URL", help="Endpoint for openai-compatible or ollama.")
@click.option("--llm-language", default="en", show_default=True, metavar="CODE")
@click.option(
    "--llm-max-tokens", type=click.IntRange(min=1000), help="Input-token budget for the scan."
)
@click.option(
    "--llm-log",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Write every request sent to the LLM, exactly as sent, to this JSONL file.",
)
@click.option(
    "--previous",
    metavar="TARGET_OR_REPORT",
    help="The approved version (a JSON report or any target): adds the update-risk rules.",
)
@click.option(
    "--baseline",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Accepted findings (from `pluginspector baseline`): they no longer count.",
)
@click.option("--max-file-bytes", type=click.IntRange(min=1), hidden=True)
def scan(
    target: str,
    platforms: set[Platform] | None,
    details: bool,
    fmt: str,
    output: Path | None,
    reports: list[tuple[str, Path]],
    recursive: bool,
    max_plugins: int,
    exclude: tuple[str, ...],
    jobs: int,
    fail_on: str | None,
    fail_on_incomplete: bool,
    min_coverage: float | None,
    follow_sources: bool,
    follow_links: bool,
    online: bool,
    osv_db: Path | None,
    inspect_dependencies: bool,
    no_llm: bool,
    llm_provider: str | None,
    llm_model: str | None,
    llm_base_url: str | None,
    llm_language: str,
    llm_max_tokens: int | None,
    llm_log: Path | None,
    previous: str | None,
    baseline: Path | None,
    max_file_bytes: int | None,
) -> None:
    """Scan a plugin, archive, git URL, marketplace, npm:/pypi: package or registry: entry."""
    if no_llm and llm_provider:
        raise click.UsageError("choose --no-llm or --llm-provider, not both")
    if jobs > 1 and llm_provider:
        # The LLM budget belongs to one scan; worker processes would each spend it.
        raise click.UsageError("--jobs runs the static scan only; use --jobs 1 with --llm-provider")
    llm = (
        options_from_cli(
            llm_provider, llm_model, llm_base_url, llm_language, llm_max_tokens, llm_log
        )
        if llm_provider
        else None
    )
    limits = IngestLimits(max_file_bytes=max_file_bytes) if max_file_bytes else IngestLimits()
    options = ScanOptions(
        platforms=platforms,
        recursive=recursive,
        max_plugins=max_plugins,
        exclude=exclude,
        limits=limits,
        follow_sources=follow_sources,
        follow_links=follow_links,
        online=online or inspect_dependencies,
        osv_db=osv_db,
        inspect_dependencies=inspect_dependencies,
        llm=llm,
        previous=previous,
        baseline=baseline,
        jobs=jobs,
    )
    try:
        report = scan_target(target, options)
    except IngestError as exc:
        fail(str(exc))
        return
    emit(report, fmt, output, reports, fail_on, fail_on_incomplete, min_coverage, details)


@main.command()
@click.argument(
    "folder", type=click.Path(exists=True, file_okay=False, path_type=Path), default=Path(".")
)
@click.option(
    "--marketplace/--plugin",
    "marketplace",
    default=None,
    help="What the repository holds. Default: a marketplace if it has a marketplace.json.",
)
@click.option(
    "--ci",
    "system",
    type=click.Choice(SYSTEMS),
    default="github",
    show_default=True,
    help="Where the check runs.",
)
@click.option(
    "--fail-on",
    type=click.Choice([s.value for s in Severity]),
    default="high",
    show_default=True,
    help="Fail the check from this severity.",
)
@click.option(
    "--online",
    is_flag=True,
    help="Look packages up there (sends names and versions to OSV.dev, npm and PyPI).",
)
def init(folder: Path, marketplace: bool | None, system: str, fail_on: str, online: bool) -> None:
    """Check every change automatically: writes the files for GitHub, GitLab or pre-commit."""
    try:
        done = set_up(folder, marketplace, system, Choices(fail_on=fail_on, online=online))
    except IngestError as exc:
        fail(str(exc))
        return
    kind = "marketplace" if done.marketplace else "plugin"
    click.echo(f"Setting up this {kind} repository:")
    for rel in done.written:
        click.echo(f"  wrote  {rel}")
    for rel in done.kept:
        click.echo(f"  kept   {rel} (already there)")
    click.echo()
    guide.print_next(guide.pipeline_next(done))


@main.command()
@click.argument(
    "folder", type=click.Path(exists=True, file_okay=False, path_type=Path), default=Path(".")
)
@click.option("--list", "show", is_flag=True, help="Only list what you can use and what it needs.")
@click.option("--reset", is_flag=True, help="Forget your saved choices.")
def setup(folder: Path, show: bool, reset: bool) -> None:
    """Choose what to turn on, step by step. Shows what each thing needs."""
    path = settings_path()
    if reset:
        found = path.exists()
        path.unlink(missing_ok=True)
        click.echo(f"Removed {path}" if found else "There were no saved choices.")
        return
    try:
        saved = load_settings()
    except SettingsError as exc:
        fail(f"{exc}. Fix it, or start again with `pluginspector setup --reset`")
        return
    machine = Machine(settings=saved)
    if show or not guide.interactive():
        guide.show_list(machine)
        if not show:
            click.echo("\nTo choose step by step, run `pluginspector setup` in a terminal.")
        return
    guide.run_guide(machine, folder)


@main.command()
@click.option("--client", "clients", callback=_platforms_cb, metavar="LIST")
@click.option("--project", type=click.Path(file_okay=False, path_type=Path))
@output_options
@gate_options
@click.option("--home", type=click.Path(file_okay=False, path_type=Path), hidden=True)
def inventory(
    clients: set[Platform] | None,
    project: Path | None,
    fmt: str,
    output: Path | None,
    reports: list[tuple[str, Path]],
    fail_on: str | None,
    fail_on_incomplete: bool,
    min_coverage: float | None,
    home: Path | None,
) -> None:
    """Scan every plugin installed for each client on this machine."""
    from pluginspector.api import inventory as installed

    emit(
        installed(clients, project=project, home=home),
        fmt,
        output,
        reports,
        fail_on,
        fail_on_incomplete,
        min_coverage,
    )


@main.command()
@click.argument("old")
@click.argument("new")
@click.option("--platform", "platforms", callback=_platforms_cb, metavar="LIST")
@output_options
@gate_options
def diff(
    old: str,
    new: str,
    platforms: set[Platform] | None,
    fmt: str,
    output: Path | None,
    reports: list[tuple[str, Path]],
    fail_on: str | None,
    fail_on_incomplete: bool,
    min_coverage: float | None,
) -> None:
    """Report only what NEW adds compared with OLD (a JSON report or any target)."""
    from pluginspector.rules.registry import load_rules
    from pluginspector.update.previous import diff_reports, load_previous

    options = ScanOptions(platforms=platforms)
    try:
        report = scan_target(new, options)
        previous = load_previous(old, options)
    except IngestError as exc:
        fail(str(exc))
        return
    result = diff_reports(previous, report, load_rules())
    emit(result, fmt, output, reports, fail_on, fail_on_incomplete, min_coverage)


@main.command()
@click.argument("target")
@click.option("--platform", "platforms", callback=_platforms_cb, metavar="LIST")
@click.option(
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    default=Path(".pluginspector-baseline.yaml"),
    show_default=True,
)
@click.option(
    "--previous",
    metavar="TARGET_OR_REPORT",
    help="Also accept the update-risk findings against this approved version.",
)
@click.option("--reason", required=True, help="Why these findings are accepted.")
@click.option(
    "--expires",
    type=click.DateTime(formats=["%Y-%m-%d"]),
    help="Stop accepting them after this date (YYYY-MM-DD).",
)
def baseline(
    target: str,
    platforms: set[Platform] | None,
    output: Path,
    previous: str | None,
    reason: str,
    expires: datetime | None,
) -> None:
    """Accept TARGET's current findings: write them to a baseline file."""
    from pluginspector.baseline import write_baseline

    try:
        report = scan_target(target, ScanOptions(platforms=platforms, previous=previous))
    except IngestError as exc:
        fail(str(exc))
        return
    output.write_text(
        write_baseline(report, reason, expires.date() if expires else None), encoding="utf-8"
    )
    count = sum(1 for pr in report.plugins for f in pr.findings if not f.inert)
    click.echo(f"pluginspector: {count} finding(s) accepted in {output}", err=True)


@main.command()
@click.argument("list_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--output-dir",
    type=click.Path(file_okay=False, path_type=Path),
    required=True,
    help="One JSON report per target, plus summary.json. Rerunning skips finished targets.",
)
@click.option("--platform", "platforms", callback=_platforms_cb, metavar="LIST")
@click.option("--jobs", type=click.IntRange(1, 32), default=1, show_default=True)
@click.option(
    "--recursive", is_flag=True, help="Treat each subdirectory of a target as one plugin."
)
@click.option("--follow-sources", is_flag=True, help="Clone remote marketplace sources.")
@click.option("--online", is_flag=True, help="Look packages up in OSV.dev, npm and PyPI.")
@click.option(
    "--osv-db",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    envvar="PLUGINSPECTOR_OSV_DB_PATH",
)
@click.option("--baseline", type=click.Path(dir_okay=False, path_type=Path))
@gate_options
def batch(
    list_file: Path,
    output_dir: Path,
    platforms: set[Platform] | None,
    jobs: int,
    recursive: bool,
    follow_sources: bool,
    online: bool,
    osv_db: Path | None,
    baseline: Path | None,
    fail_on: str | None,
    fail_on_incomplete: bool,
    min_coverage: float | None,
) -> None:
    """Scan every target listed in LIST_FILE (one per line; # starts a comment)."""
    from pluginspector.baseline import load_baseline
    from pluginspector.batch import run_batch

    if baseline is not None:
        try:
            load_baseline(baseline)  # fail once, up front, rather than once per target
        except IngestError as exc:
            fail(str(exc))
            return
    options = ScanOptions(
        platforms=platforms,
        recursive=recursive,
        follow_sources=follow_sources,
        online=online,
        osv_db=osv_db,
        baseline=baseline,
    )
    gates = Gates(
        fail_on=Severity(fail_on) if fail_on else None,
        fail_on_incomplete=fail_on_incomplete,
        min_coverage=min_coverage,
    )
    code, scanned, resumed = run_batch(list_file, output_dir, options, gates, jobs)
    click.echo(
        f"pluginspector: {scanned} scanned, {resumed} already done; see {output_dir}/summary.json",
        err=True,
    )
    sys.exit(code)


_LOOPBACK = {"127.0.0.1", "::1", "localhost"}


@main.command()
@click.option(
    "--http",
    "http",
    metavar="HOST:PORT",
    help="Serve Streamable HTTP on a loopback address (e.g. 127.0.0.1:8765) instead of stdio.",
)
def mcp(http: str | None) -> None:
    """Run PluginSpector as an MCP server (tools: scan_plugin, inventory, explain_rule)."""
    host, port = None, 0
    if http is not None:
        raw_host, sep, raw_port = http.rpartition(":")
        host = raw_host.strip("[]")
        if not sep or not raw_port.isdigit() or not 0 < int(raw_port) < 65536:
            raise click.BadParameter("expected HOST:PORT", param_hint="--http")
        if host not in _LOOPBACK:
            raise click.BadParameter(
                f"{host!r} is not a loopback address; the server only listens on "
                "127.0.0.1, ::1 or localhost",
                param_hint="--http",
            )
        port = int(raw_port)
    try:
        from pluginspector.mcp_server import build_server
    except ImportError:
        fail("the MCP server needs the mcp extra: pip install 'pluginspector[mcp]'")
        return
    server = build_server()
    if host is None:
        server.run("stdio")
    else:
        server.run("streamable-http", host=host, port=port)


@main.command("_inspect-worker", hidden=True)
def inspect_worker() -> None:
    """Internal: the isolated process that unpacks and analyzes dependency packages."""
    from pluginspector.ingest.isolate import worker_main

    worker_main(sys.stdin, sys.stdout)


@main.command()
@click.argument("target")
@click.option("--platform", "platforms", callback=_platforms_cb, metavar="LIST")
def card(target: str, platforms: set[Platform] | None) -> None:
    """Print only the capability card: what the plugin can do."""
    from pluginspector.report.terminal import render_cards

    try:
        report = scan_target(target, ScanOptions(platforms=platforms))
    except IngestError as exc:
        fail(str(exc))
        return
    render_cards(report, Console(highlight=False, soft_wrap=True))


@main.group()
def rules() -> None:
    """List and explain rules."""


@rules.command("list")
@click.option("--format", "fmt", type=click.Choice(("terminal", "json")), default="terminal")
def rules_list(fmt: str) -> None:
    """List every rule in the catalog."""
    import json

    from pluginspector.rules.registry import load_rules

    catalog = load_rules()
    if fmt == "json":
        click.echo(json.dumps([r.model_dump(mode="json") for r in catalog.values()], indent=2))
        return
    for r in catalog.values():
        click.echo(f"{r.id:<5} {r.severity.value:<8} {r.status:<7} {r.title}")


@rules.command("explain")
@click.argument("rule_id")
def rules_explain(rule_id: str) -> None:
    """Explain one rule: what it checks, why, and how to fix it."""
    from pluginspector.rules.registry import load_rules

    r = load_rules().get(rule_id.upper())
    if r is None:
        fail(f"unknown rule {rule_id!r}; see `pluginspector rules list`")
        return
    width = min(shutil.get_terminal_size().columns, 96)

    def say(text: str) -> None:
        click.echo(textwrap.fill(text, width, subsequent_indent="     ", break_long_words=False))

    say(f"{r.id}: {r.title}")
    click.echo(f"severity: {r.severity.value}    status: {r.status}    category: {r.category}")
    say(f"why: {r.rationale}")
    if r.remediation:
        say(f"fix: {r.remediation}")
    if r.owasp:
        click.echo(f"owasp: {', '.join(r.owasp)}")
    for ref in r.references:
        click.echo(f"see: {ref}")
