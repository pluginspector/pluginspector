# ruff: noqa: E501 - the catalog reads best one feature to a line
"""Everything PluginSpector can do that you may turn on: what it is for, what it needs, what
leaves your computer, and whether this computer is ready for it.

`pluginspector setup --list` prints this. ``covers`` names the options, commands, variables,
providers and Action inputs a feature stands for; a test fails when one is missing here, so the
list stays complete. The checks only look (a program on the PATH, a variable that is set): they
never run a program, contact a server or show a secret.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import socket
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pluginspector import __version__
from pluginspector.llm.config import ProviderSpec, load_providers

NOTHING = "nothing"
AS_GROUP = "plugin text with secrets masked, to the service you name"  # said by the group
CLIENTS = {  # client -> (its program, its folder in the home folder)
    "claude": ("claude", ".claude"),
    "bob": ("bob", ".bob"),
    "codex": ("codex", ".codex"),
    "copilot": ("copilot", ".copilot"),
    "gemini": ("gemini", ".gemini"),
}


def _module(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def _listening(port: int) -> bool:
    """Whether a program on this computer answers on a port. Nothing leaves the computer."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.3):
            return True
    except OSError:
        return False


@dataclass
class Machine:
    """What the checks may look at. Tests hand in their own."""

    env: Mapping[str, str] = field(default_factory=lambda: os.environ)
    home: Path = field(default_factory=Path.home)
    settings: dict[str, Any] = field(default_factory=dict)
    which: Callable[[str], str | None] = shutil.which
    module: Callable[[str], bool] = _module
    listening: Callable[[int], bool] = _listening

    def clients(self) -> list[str]:
        """The AI clients that seem to be used here."""
        return [
            name
            for name, (program, folder) in CLIENTS.items()
            if self.which(program) or (self.home / folder).is_dir()
        ]


@dataclass(frozen=True)
class State:
    kind: Literal["on", "ready", "needs"]
    note: str = ""


READY = State("ready")


@dataclass(frozen=True)
class Feature:
    group: str
    title: str
    what: str
    needs: str
    sends: str
    use: str
    covers: tuple[str, ...]
    state: Callable[[Machine], State] = lambda m: READY


def saved(*keys: str) -> Callable[[Machine], State]:
    def state(m: Machine) -> State:
        on = [f"{k}: {v}" if v is not True else k for k in keys if (v := m.settings.get(k))]
        return State("on", ", ".join(on)) if on else READY

    return state


def program(name: str, why: str = "") -> Callable[[Machine], State]:
    return lambda m: READY if m.which(name) else State("needs", why or f"`{name}` is not installed")


def snapshot_missing(folder: str) -> str:
    """What an offline OSV folder lacks, or ""."""
    root = Path(folder).expanduser()
    if not root.is_dir():
        return f"{folder} is not a folder"
    found = [e for e in ("npm", "PyPI") if (root / e / "all.zip").is_file() or (root / e).is_dir()]
    return "" if found else f"{folder} has neither npm/all.zip nor PyPI/all.zip"


def _online(m: Machine) -> State:
    return State("on") if m.settings.get("online") else READY


def _snapshot(m: Machine) -> State:
    folder = m.settings.get("osv-db") or m.env.get("PLUGINSPECTOR_OSV_DB_PATH")
    if not folder:
        return State("needs", "no downloaded copy chosen yet")
    missing = snapshot_missing(folder)
    return State("needs", missing) if missing else State("on", folder)


def _signatures(m: Machine) -> State:
    folder = m.env.get("PLUGINSPECTOR_SIGNATURES_DIR")
    if not folder:
        return State("needs", "PLUGINSPECTOR_SIGNATURES_DIR is not set (the built-in ones are on)")
    if not any(Path(folder).glob("*.yar")):
        return State("needs", f"no *.yar files in {folder}")
    return State("on", folder)


def _inventory(m: Machine) -> State:
    found = m.clients()
    if not found:
        return State("needs", "no AI client found on this computer")
    return State("ready", "found " + ", ".join(found))


def provider_missing(spec: ProviderSpec, m: Machine) -> str:
    """What an LLM provider still needs here, in words, or ""."""
    have = [c for c in spec.credentials if m.env.get(c)]
    if spec.kind == "cli":
        name = spec.argv[0]
        return "" if m.which(name) else f"`{name}` is not installed"
    if spec.name == "ollama":
        return "" if m.listening(11434) else "Ollama is not running on this computer"
    if spec.name == "openai-compatible":
        return "give the address and model of your server"
    if spec.kind == "sdk" and not m.module("anthropic"):
        return "extra package missing: pip install 'pluginspector[anthropic]'"
    if spec.name == "watsonx":
        missing = [c for c in spec.credentials if c not in have]
        return f"{', '.join(missing)} not set" if missing else ""
    return "" if have else f"{' or '.join(spec.credentials)} not set"


_PROVIDERS = {
    "anthropic": ("Claude, over the API", "An Anthropic API key in ANTHROPIC_API_KEY, and the extra package `pluginspector[anthropic]`."),
    "openai": ("OpenAI, over the API", "An OpenAI API key in OPENAI_API_KEY."),
    "gemini": ("Google Gemini, over the API", "A Gemini API key in GEMINI_API_KEY or GOOGLE_API_KEY."),
    "watsonx": ("IBM watsonx.ai, over the API", "WATSONX_APIKEY, WATSONX_PROJECT_ID and WATSONX_URL (https://<region>.ml.cloud.ibm.com)."),
    "openai-compatible": ("Your own or another OpenAI-style server", "Its address (--llm-base-url) and model (--llm-model). A key in PLUGINSPECTOR_LLM_API_KEY if it wants one."),
    "ollama": ("Ollama, on your own computer", "Ollama running, with a model pulled (default gemma3:12b). No account."),
    "claude-cli": ("Claude Code, with your login", "`claude` installed and signed in."),
    "codex-cli": ("Codex CLI, with your login", "`codex` installed and signed in."),
    "gemini-cli": ("Gemini CLI, with your login", "`gemini` installed and signed in."),
    "copilot-cli": ("Copilot CLI, with your login", "`copilot` installed and signed in."),
    "bob-cli": ("Bob, with your API key", "`bob` installed, and a Bob API key in BOB_API_KEY."),
}  # fmt: skip


def provider_title(name: str) -> str:
    return _PROVIDERS[name][0]


def provider_command(name: str, target: str = "./my-plugin") -> str:
    extra = {
        "openai-compatible": " --llm-base-url https://my-server/v1 --llm-model my-model",
        "ollama": " --llm-model gemma3:12b",
    }
    return f"pluginspector {target} --llm-provider {name}{extra.get(name, '')}"


def _provider(spec: ProviderSpec) -> Feature:
    title, needs = _PROVIDERS[spec.name]

    def state(m: Machine) -> State:
        missing = provider_missing(spec, m)
        note = "signed in? not checked" if spec.kind == "cli" else ""
        return State("needs", missing) if missing else State("ready", note)

    return Feature(
        "AI review",
        title,
        "",
        needs,
        NOTHING if spec.name == "ollama" else AS_GROUP,
        provider_command(spec.name),
        (f"provider:{spec.name}", *(f"env:{c}" for c in spec.credentials)),
        state,
    )


# Said once, under the group's name.
GROUP_NOTES = {
    "AI review": "Reads all text and code for harm that no fixed rule describes, checks that the plugin "
    "does what it says, and gives a second opinion on the findings. It sends plugin text, with secrets masked, to the service you name, so it is never "
    "saved as a default: you ask for it on each scan.",
}
MCP_COMMAND = f"npx -y pluginspector@{__version__} mcp"


def features() -> list[Feature]:
    scan, vuln, ai = "Scanning", "Packages and malware", "AI review"
    reports, trust = "Reports", "Updates and accepted risks"
    ci, tools = "Pipelines", "Inside your tools"
    return [
        Feature(scan, "Judge for the AI clients you use", "The same plugin can be safe in one client and risky in another. Without this, the plugin's own files decide.", "Nothing.", NOTHING, "pluginspector ./my-plugin --platform claude,bob", ("scan --platform", "action:platform"), saved("platform")),
        Feature(scan, "Fail on more than DO NOT INSTALL", "Decide which findings stop you or your pipeline: low, medium, high or critical.", "Nothing.", NOTHING, "pluginspector ./my-plugin --fail-on high", ("scan --fail-on", "action:fail-on"), saved("fail-on")),
        Feature(scan, "Fail when something could not be read", "A plugin that is only partly readable does not pass. You can also ask for a minimum share.", "Nothing.", NOTHING, "pluginspector ./my-plugin --fail-on-incomplete --min-coverage 0.9", ("scan --fail-on-incomplete", "scan --min-coverage", "action:fail-on-incomplete"), saved("fail-on-incomplete")),
        Feature(scan, "Always show every detail", "Minor, accepted and unused findings too, one line each.", "Nothing.", NOTHING, "pluginspector ./my-plugin --details", ("scan --details",), saved("details")),
        Feature(scan, "Check the plugins you already installed", "Finds and scans the plugins of every AI client on this computer.", "At least one of Claude Code, Bob, Codex, Copilot CLI or Gemini CLI.", NOTHING, "pluginspector inventory", ("cmd:inventory",), _inventory),
        Feature(scan, "Scan a repository by its address", "Downloads and reads it, without running it. Zip and tar archives work too.", "Git and internet.", "the address, to its host", "pluginspector https://github.com/owner/repo", ("cmd:scan", "action:target"), program("git")),
        Feature(scan, "Scan a package or a listed MCP server", "Something on npm, PyPI or the MCP Registry, before you install it.", "Internet, and --online.", "the package name, to its registry", "pluginspector scan npm:some-mcp-server --online", ("cmd:scan",)),
        Feature(scan, "Scan many plugins at once", "A folder of plugins, a marketplace, or a list in a file. Several at a time, with some paths left out.", "For a list: a file with one plugin per line.", NOTHING, "pluginspector scan ./plugins --recursive --jobs 4", ("scan --recursive", "scan --jobs", "scan --max-plugins", "scan --exclude", "cmd:batch")),
        Feature(scan, "Follow a marketplace to other repositories", "Also downloads and scans the plugins that a marketplace only links to.", "Git and internet.", "the addresses, to their hosts", "pluginspector scan ./marketplace --follow-sources", ("scan --follow-sources",), program("git")),
        Feature(scan, "Follow the links in a plugin", "Also downloads and scans the files and repositories that the plugin tells the agent to use. Without this they are only named.", "Git and internet. Works for GitHub, GitLab and Bitbucket.", "the addresses, to their hosts", "pluginspector ./my-plugin --follow-links", ("scan --follow-links",), saved("follow-links")),
        Feature(vuln, "Known vulnerabilities, looked up online", "Finds packages of the plugin with a published security problem, and packages that are brand new or do not exist.", "Internet, and packages pinned to exact versions.", "package names and versions, to OSV.dev, npm and PyPI", "pluginspector ./my-plugin --online", ("scan --online", "env:XDG_CACHE_HOME", "env:PLUGINSPECTOR_CACHE_DIR"), _online),
        Feature(vuln, "Known vulnerabilities, without internet", "The same check against a copy of the database on your disk.", "A folder with npm/all.zip and PyPI/all.zip from https://osv-vulnerabilities.storage.googleapis.com, renewed now and then.", NOTHING, "pluginspector ./my-plugin --osv-db ~/osv", ("scan --osv-db", "env:PLUGINSPECTOR_OSV_DB_PATH"), _snapshot),
        Feature(vuln, "Look inside the packages too", "Downloads the plugin's packages and scans their code, without installing or running them. Slower.", "Internet, and packages pinned to exact versions.", "package names and versions, to OSV.dev, npm and PyPI", "pluginspector ./my-plugin --inspect-dependencies", ("scan --inspect-dependencies",), saved("inspect-dependencies")),
        Feature(vuln, "Your own malware signatures", "Your YARA rules, next to the built-in ones.", "A folder of *.yar files, named in PLUGINSPECTOR_SIGNATURES_DIR.", NOTHING, "PLUGINSPECTOR_SIGNATURES_DIR=~/yara pluginspector ./my-plugin", ("env:PLUGINSPECTOR_SIGNATURES_DIR",), _signatures),
        *(_provider(spec) for spec in load_providers().values()),
        Feature(ai, "Control the AI review", "Another model or language, a spending limit, a time limit, and a log of every byte that is sent. --no-llm makes sure it stays off.", "One of the services above.", AS_GROUP, "pluginspector ./my-plugin --llm-provider claude-cli --llm-max-tokens 50000 --llm-log sent.jsonl", ("scan --llm-provider", "scan --llm-model", "scan --llm-base-url", "scan --llm-language", "scan --llm-max-tokens", "scan --llm-log", "scan --no-llm", "env:PLUGINSPECTOR_MAX_WORKFLOW_SECONDS")),
        Feature(reports, "A page to share", "One HTML file with the verdict, the reasons and the fixes.", "Nothing.", NOTHING, "pluginspector ./my-plugin --report html=report.html", ("scan --report",)),
        Feature(reports, "Reports for other tools", "JSON for scripts, SARIF for code scanning, Markdown for pull requests, aibom, a parts list in CycloneDX, and agent, a report an AI agent can read safely.", "Nothing.", NOTHING, "pluginspector ./my-plugin --format json --output report.json", ("scan --format", "scan --output", "action:sarif")),
        Feature(reports, "Only what a plugin can do", "Its abilities, without the findings.", "Nothing.", NOTHING, "pluginspector card ./my-plugin", ("cmd:card",)),
        Feature(reports, "Look up a check", "Lists all checks, or explains one: why it matters and how to fix it.", "Nothing.", NOTHING, "pluginspector rules explain HK2", ("cmd:rules",)),
        Feature(trust, "Compare an update with what you approved", "Shows new hooks, new servers and more permissions. `diff` shows only the changes.", "A JSON report of the approved version, or that version itself.", NOTHING, "pluginspector ./my-plugin --previous approved.json", ("scan --previous", "cmd:diff", "action:previous")),
        Feature(trust, "Accept a finding", "Writes down what you accept and why. It stays in the report but no longer counts.", "A reason. An end date if you want one.", NOTHING, 'pluginspector baseline ./my-plugin --reason "Reviewed by Sam"', ("scan --baseline", "cmd:baseline", "action:baseline")),
        Feature(ci, "GitHub, for one plugin", "Checks every pull request, comments on it, and lists findings in the Security tab.", "A GitHub repository with Actions on. Private repositories need GitHub code security for the Security tab.", NOTHING, "pluginspector init", ("cmd:init", "action:comment", "action:upload-sarif", "action:token", "action:args", "action:version", "action:binary")),
        Feature(ci, "GitHub, for a marketplace", "Checks every submission, also from forks, against the plugins you approved.", "As above, and the check made required on your main branch.", NOTHING, "pluginspector init --marketplace", ("cmd:init", "action:comment-from")),
        Feature(ci, "GitLab", "Scans on every pipeline and keeps the reports.", "A GitLab project with a runner that can use containers.", NOTHING, "pluginspector init --ci gitlab", ("cmd:init",)),
        Feature(ci, "Before every commit", "Scans on your computer when you commit.", "The pre-commit program: https://pre-commit.com", NOTHING, "pluginspector init --ci pre-commit", ("cmd:init",), program("pre-commit")),
        Feature(ci, "Any other pipeline", "One container, with no Python or Node. It runs without network access.", "Docker or another container runner.", NOTHING, f'docker run --rm --network none -v "$PWD:/scan:ro" ghcr.io/pluginspector/pluginspector:{__version__} scan /scan --fail-on high', ("cmd:scan",), program("docker")),
        Feature(tools, "Let your AI assistant check plugins", "An MCP server: the assistant can scan a plugin before it installs one. It never turns on online checks or the AI review.", "Node.js, and a client that can use MCP servers.", NOTHING, MCP_COMMAND, ("cmd:mcp",), program("npx", "Node.js is not installed")),
        Feature(tools, "In VS Code", "Findings on their line while you write a plugin.", "VS Code, the extension from docs/vscode.md, and `pluginspector` installed.", NOTHING, "see https://pluginspector.github.io/pluginspector/vscode/", ("doc:vscode",), program("code", "`code` is not installed")),
        Feature(tools, "Your own defaults", "The choices of this setup, used on every scan. A value you type wins.", "Nothing.", NOTHING, "pluginspector setup (once without them: pluginspector --no-settings ./my-plugin)", ("cmd:setup", "main --no-settings", "env:PLUGINSPECTOR_NO_SETTINGS"), lambda m: State("on") if m.settings else READY),
        Feature(tools, "Another copy of the scanner for npx", "The npm launcher runs the program you name, for example on a computer without internet.", "A pluginspector program file.", NOTHING, "PLUGINSPECTOR_BINARY=/opt/pluginspector npx pluginspector ./my-plugin", ("env:PLUGINSPECTOR_BINARY",)),
    ]  # fmt: skip
