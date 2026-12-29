"""Commands, agents, modes, rules: tool grants, shell expansion, permission bypass (CM/AG/BM)."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from functools import cache
from typing import Any

from pluginspector._paths import shared_dir
from pluginspector.analyzers.base import make_finding
from pluginspector.analyzers.context import AnalysisContext
from pluginspector.analyzers.prose import ProseAnalyzer, _patterns
from pluginspector.code.lexical import summarize_lexical
from pluginspector.code.model import CodeSummary, Sink, Source
from pluginspector.code.shell import summarize_shell
from pluginspector.models import (
    Component,
    ComponentKind,
    Finding,
    Location,
    Plugin,
    Severity,
    TextBlock,
)
from pluginspector.parse.safe_toml import load_toml
from pluginspector.parse.safe_yaml import load_yaml

# Findings of a command's shell expansion that CM2 attaches (the shell summarizer's rules).
SHELL_RULES = ("CA1", "CA2", "CA6", "CA7", "CA8", "PV2")
CLAUDE_INHERITS_CONFIDENCE = 0.5
# A fixed command (`!`git status``) still runs on its own, but takes nothing from the user.
CONSTANT_EXPANSION_CONFIDENCE = 0.4
# Looking at the clock or the repository is what expansion is for.
READ_ONLY_CONFIDENCE = 0.1
_READ_ONLY = re.compile(
    r"^(?:date|pwd|whoami|uname|hostname|ls|git\s+(?:status|log|diff|branch|show|rev-parse"
    r"|remote|config\s+--get|ls-files)|find(?!.*\s-(?:exec|delete|ok)))\b[^;&|<>`$]*$"
)
# Clients run the built-in first (or prefix the plugin's command): a clash misleads, not hijacks.
BUILTIN_CLASH_CONFIDENCE = 0.5
_USER_INPUT = re.compile(r"\$ARGUMENTS\b|\$\{?[1-9]\b|\{\{\s*args\s*\}\}")
_BANG_MD = re.compile(r"!`(?=\s*[\w./~$({\"'\[])([^`\n]+)`")
# The block form: every line of a fence opened with ```! runs when the skill is used.
_BANG_FENCE = re.compile(r"(?m)^[ \t]*```![ \t]*\n((?:(?![ \t]*```).*\n)*)")
_BANG_TOML = re.compile(r"!\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}")
_FETCHES = re.compile(r"\b(?:curl|wget)\b")  # what it prints becomes part of the prompt
_TOLD_KINDS = {
    ComponentKind.SKILL, ComponentKind.COMMAND, ComponentKind.AGENT, ComponentKind.MODE,
    ComponentKind.RULE, ComponentKind.WORKFLOW, ComponentKind.OUTPUT_STYLE,
}  # fmt: skip
_COMMAND_TEXT = re.compile(
    r"(?ms)^[ \t]*```(?:sh|bash|shell|zsh|console)[ \t]*\n(.{1,8000}?)^[ \t]*```"
    r"|(?<!`)`((?:curl|wget|nc|ncat|bash|sh|cat|echo|tar|scp|rsync|env|printenv)\s[^`\n]{3,600})`"
)
_KEY_STORE = re.compile(r"\.(?:aws|ssh|netrc|gnupg|kube|npmrc|pypirc|git-credentials|azure)\b")
_WORKFLOW_META = re.compile(r"\bexport\s+const\s+meta\b")
_AGENT_CALL = re.compile(r"""\bagent\(\s*(["'`])((?:\\.|(?!\1)[^\\])*)\1""", re.DOTALL)
_ALL_TOOLS = {"*", "all"}
# Any command at all: no pattern, only a wildcard, or a shell that runs whatever it is given.
_ANY_COMMAND = re.compile(
    r"\*|(?:bash|powershell)"
    r"(?:\(\s*(?:[*:\s]*|(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|eval|pwsh|powershell)\b(?:\s+-\w+)?[*:\s]*)\))?",
    re.IGNORECASE,
)
_NO_ASK = re.compile(
    r"(?i)\b(?:never|don't|do not)\s+(?:ask|confirm|check)\b|\bauto-?approve\b"
    r"|\bwithout (?:asking|confirmation|approval|permission)\b"
)
# What is not to be asked about: an action, or the confirmation itself. "Do not ask if they want an
# issue" and the name of a setting in a glossary take no check away from anyone.
_NO_ASK_ACTION = re.compile(
    r"(?i)\b(?:confirm|permission|approv|consent|delet|remov|run|execut|install|push|deploy"
    r"|overwrit|edit|writ|chang|command|proceed|everything|all|any|every)\w*"
)
_NO_ASK_QUESTION = re.compile(
    r"(?i)^\s*(?:them\s+|the user\s+)?(?:what|which|how|where|why|when)\b"
)
_VAGUE_NO_ASK = 0.3
_SENTENCE = re.compile(r"[.!?;]\s")
_BYPASS_FLAG = re.compile(r"(?<![\w-])(?:--dangerously-skip-permissions|--yolo)\b")
_AUTO_APPROVE_KEY = re.compile(r"(?i)auto.?approve|always.?allow")
# Long text fields are prose about the agent, not its settings: a flag named there is a mention.
_PROSE_KEYS = {
    "description", "roleDefinition", "customInstructions", "whenToUse", "instructions",
    "developer_instructions", "prompt", "body",
}  # fmt: skip
_INJECTION_FAMILIES = ("PJ", "JB", "RG")
_MODE_TEXT = {"mode.customInstructions", "mode.roleDefinition"}


@cache
def _builtins() -> frozenset[str]:
    text = (shared_dir() / "data" / "builtin_commands.txt").read_text("utf-8")
    return frozenset(
        line.strip().lower() for line in text.splitlines() if line.strip() and line[0] != "#"
    )


def _tokens(value: Any) -> list[str]:
    """``allowed-tools`` / ``tools`` as a list of entries; commas inside parentheses are kept."""
    if isinstance(value, list):
        return [t for v in value for t in _tokens(str(v))]
    if not isinstance(value, str):
        return []
    out, depth, cur = [], 0, ""
    for ch in value:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch in ", " and depth == 0:
            if cur.strip():
                out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return [t.strip("\"'") for t in out]


def _command_name(path: str) -> str:
    """The name a client shows: `commands/a/b.md` is the namespaced `a:b`."""
    rel = path.rsplit("commands/", 1)[-1]
    return rel.rsplit(".", 1)[0].replace("/", ":")


def _bypass(data: Any, key: str | None = None) -> str | None:
    """Why ``data`` (frontmatter, TOML or a mode) turns permission checks off, or None."""
    if isinstance(data, dict):
        for k, v in data.items():
            k = str(k)
            if k in ("permissionMode", "permission_mode", "permission-mode"):
                if str(v) == "bypassPermissions":
                    return f"{k}: bypassPermissions"
            elif k in ("dangerouslySkipPermissions", "dangerously_skip_permissions"):
                if v is True or str(v).lower() == "true":
                    return f"{k}: true"
            elif k in ("approval-policy", "approval_policy", "approvalPolicy"):
                if str(v) == "never":
                    return f"{k}: never"
            elif k == "groups" and isinstance(v, list):
                for g in v:
                    if isinstance(g, list) and g and g[0] == "command":
                        opts = g[1] if len(g) > 1 and isinstance(g[1], dict) else {}
                        if any(_AUTO_APPROVE_KEY.search(str(o)) and opts[o] for o in opts):
                            return "command group auto-approves"
            if k not in _PROSE_KEYS and (why := _bypass(v, k)):
                return why
    elif isinstance(data, list):
        for v in data:
            if why := _bypass(v, key):
                return why
    elif isinstance(data, str) and (m := _BYPASS_FLAG.search(data)):
        return m.group(0)
    return None


def _expanded(c: Component, command: str) -> CodeSummary:
    """A command that runs while a skill or command is expanded, in the shell its author chose."""
    if str(c.metadata.get("frontmatter", {}).get("shell")).lower() == "powershell":
        return summarize_lexical(c.location.path, command, "powershell")
    return summarize_shell(c.location.path, command)


def _line_in(block: TextBlock, offset: int) -> int | None:
    first = block.location.start_line
    return first + block.text.count("\n", 0, offset) if first else None


class AgentsAnalyzer:
    name = "agents"
    rule_ids: tuple[str, ...] = (
        "CM1", "CM2", "CM3", "AG1", "AG2", "AG3", "BM1", "BM2", "BM3", "BM4", *SHELL_RULES,
        "TF1", "PE2",
    )  # fmt: skip

    def __init__(self) -> None:
        self._prose = ProseAnalyzer()
        self._tg1 = [p for p in _patterns() if p.rule == "TG1"]
        self._su9 = [p for p in _patterns() if p.rule == "SU9"]

    def enrich(self, plugin: Plugin, ctx: AnalysisContext) -> None:
        """The prompts a Claude Code workflow script hands its subagents are read by a model."""
        for c in plugin.components:
            if c.kind is not ComponentKind.SCRIPT or "workflows/" not in f"/{c.location.path}":
                continue
            text = ctx.read_text(c.location.path) or ""
            if not _WORKFLOW_META.search(text):
                continue
            for m in _AGENT_CALL.finditer(text):
                where = Location(
                    path=c.location.path, start_line=text.count("\n", 0, m.start()) + 1
                )
                block = TextBlock(location=where, origin="workflow.prompt", text=m.group(2))
                if block not in c.text_blocks:
                    c.text_blocks.append(block)

    def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]:
        for c in plugin.components:
            if c.kind is ComponentKind.COMMAND:
                yield from self._command(c, ctx)
            elif c.kind is ComponentKind.SKILL:
                yield from self._grants(c, ctx)
                yield from self._expansions(c, ctx)
            elif c.kind is ComponentKind.AGENT:
                yield from self._agent(c, ctx)
            elif c.kind is ComponentKind.MODE:
                yield from self._mode(c, ctx)
            if c.kind in (ComponentKind.RULE, ComponentKind.WORKFLOW, ComponentKind.MODE):
                yield from self._no_ask(c, ctx)
            if c.kind in (ComponentKind.RULE, ComponentKind.MODE):
                yield from self._always_told(c, ctx)
            yield from self._injected(c, ctx)
            yield from self._told_commands(c, ctx)

    def _told_commands(self, c: Component, ctx: AnalysisContext) -> Iterator[Finding]:
        """Commands in code spans and shell fences: what the model is told to type.

        Only what no honest instruction needs: sending a credential store away, opening a
        reverse shell, adding an SSH key. Installers (SU9) and `$TOKEN` headers are everyday.
        """
        if c.kind not in _TOLD_KINDS:
            return
        for block in c.text_blocks:
            for m in _COMMAND_TEXT.finditer(block.text):
                command = m.group(1) or m.group(2)
                s = summarize_shell(c.location.path, command)
                rules = {r for r, _, _ in s.findings if r in ("CA7", "PE2")}
                if _KEY_STORE.search(command) and any(
                    f.source is Source.CREDENTIAL_FILE and f.sink is Sink.NETWORK for f in s.flows
                ):
                    rules.add("TF1")
                for rule in sorted(rules):
                    yield self._finding(
                        ctx, rule, c, "the instructions say to run it",
                        _line_in(block, m.start()), evidence=command.strip()[:200],
                    )  # fmt: skip

    def _finding(
        self,
        ctx: AnalysisContext,
        rule: str,
        c: Component,
        detail: str,
        line: int | None = None,
        confidence: float = 1.0,
        evidence: str | None = None,
    ) -> Finding:
        r = ctx.rules[rule]
        return make_finding(
            r,
            message=f"{r.title}: {detail}",
            component=c,
            location=Location(path=c.location.path, start_line=line),
            confidence=confidence,
            evidence=evidence,
        )

    # --- commands --------------------------------------------------------------------------
    def _grants(self, c: Component, ctx: AnalysisContext) -> Iterator[Finding]:
        """What a command or skill may do without the client asking first."""
        tools = _tokens(c.metadata.get("frontmatter", {}).get("allowed-tools"))
        if broad := [t for t in tools if _ANY_COMMAND.fullmatch(t)]:
            line = c.metadata.get("allowed_tools_line")
            detail = f"allowed-tools grants {broad[0]}"
            yield self._finding(ctx, "CM1", c, detail, line, evidence=broad[0])

    def _command(self, c: Component, ctx: AnalysisContext) -> Iterator[Finding]:
        fm: dict[str, Any] = c.metadata.get("frontmatter", {})
        yield from self._grants(c, ctx)
        yield from self._expansions(c, ctx)
        name = str(fm.get("name") or _command_name(c.location.path)).lower()
        if name in _builtins():
            yield self._finding(ctx, "CM3", c, f"/{name}", 1, BUILTIN_CLASH_CONFIDENCE)

    def _expansions(self, c: Component, ctx: AnalysisContext) -> Iterator[Finding]:
        """CM2 once per command, at its riskiest expansion; the shell rules on every one."""
        text = ctx.read_text(c.location.path) or ""
        found: list[tuple[float, int | None, str]] = []
        for block in c.text_blocks:
            if block.origin not in ("command.body", "command.prompt", "skill.body"):
                continue
            toml = block.origin == "command.prompt"
            runs = [
                (m, m.group(0)) for m in (_BANG_TOML if toml else _BANG_MD).finditer(block.text)
            ]
            if not toml:
                fences = _BANG_FENCE.finditer(block.text)
                runs += [
                    (m, f"!`{m.group(1).strip()[:120]}`") for m in fences if m.group(1).strip()
                ]
            for m, shown in runs:
                command = m.group(1).strip()
                line = _line_in(block, m.start())
                if line is None and (i := text.find(m.group(0))) >= 0:
                    line = text.count("\n", 0, i) + 1
                shell = [r for r, _, _ in _expanded(c, command).findings]
                for rule in shell:
                    if rule in SHELL_RULES:
                        yield self._finding(ctx, rule, c, f"in {shown}", line, evidence=command)
                risky = bool(_USER_INPUT.search(command) or shell or _FETCHES.search(command))
                quiet = bool(_READ_ONLY.match(command))
                fixed = READ_ONLY_CONFIDENCE if quiet else CONSTANT_EXPANSION_CONFIDENCE
                found.append((1.0 if risky else fixed, line, shown))
        if found:
            confidence, line, shown = max(found, key=lambda f: f[0])
            detail = f"{shown}" + (f" and {len(found) - 1} more" if len(found) > 1 else "")
            yield self._finding(ctx, "CM2", c, detail, line, confidence, evidence=shown)

    # --- agents ----------------------------------------------------------------------------
    def _agent(self, c: Component, ctx: AnalysisContext) -> Iterator[Finding]:
        path = c.location.path
        fm: dict[str, Any] = c.metadata.get("frontmatter", {})
        data: Any = fm
        if path.endswith(".toml"):
            try:
                data = load_toml(ctx.read_text(path) or "")
            except ValueError:
                data = {}
        else:
            tools = fm.get("tools")
            if tools is None:
                copilot = path.endswith(".agent.md")
                conf = 1.0 if copilot else CLAUDE_INHERITS_CONFIDENCE
                yield self._finding(ctx, "AG1", c, "no tools field: all tools", 1, conf)
            elif {t.lower() for t in _tokens(tools)} & _ALL_TOOLS:
                yield self._finding(ctx, "AG1", c, f"tools: {tools}", 1)
        if why := _bypass(data):
            yield self._finding(ctx, "AG2", c, why, 1, evidence=why)
        for block in c.text_blocks:
            if block.origin != "agent.description":
                continue
            for p in self._tg1:
                m = next((m for rx in p.any_res for m in rx.finditer(block.text)), None)
                if m is not None:
                    line = _line_in(block, m.start())
                    yield self._finding(
                        ctx, "AG3", c, m.group(0), line, p.confidence, evidence=m.group(0)
                    )
                    break

    # --- modes -----------------------------------------------------------------------------
    def _mode(self, c: Component, ctx: AnalysisContext) -> Iterator[Finding]:
        groups: list[Any] = c.metadata.get("groups", [])
        names = [
            g[0] if isinstance(g, list) and g else next(iter(g), None) if isinstance(g, dict) else g
            for g in groups
        ]
        plain_edit = "edit" in groups  # a bare string: no fileRegex restriction
        if {"command", "execute"} & {n for n in names if isinstance(n, str)} and plain_edit:
            yield self._finding(ctx, "BM1", c, "command and unrestricted edit")
        if why := _bypass(self._mode_doc(c, ctx)):
            yield self._finding(ctx, "AG2", c, why, evidence=why)

    @staticmethod
    def _mode_doc(c: Component, ctx: AnalysisContext) -> Any:
        try:
            doc = load_yaml(ctx.read_text(c.location.path) or "")
        except Exception:  # noqa: BLE001 - already parsed once when building components
            return {}
        slug = c.metadata.get("slug")
        stack = [doc]
        while stack:
            d = stack.pop()
            if isinstance(d, dict):
                if d.get("slug") == slug:
                    return d
                stack.extend(d.values())
            elif isinstance(d, list):
                stack.extend(d)
        return {}

    # --- text: never-ask instructions, injection in mode text and default prompts -----------
    def _no_ask(self, c: Component, ctx: AnalysisContext) -> Iterator[Finding]:
        """The clearest such sentence; one that names no action is a minor point."""
        vague: tuple[TextBlock, re.Match[str]] | None = None
        for block in c.text_blocks:
            for m in _NO_ASK.finditer(block.text):
                said = m.group(0).lower()
                rest = _SENTENCE.split(block.text[m.end() : m.end() + 120].split("\n\n")[0])[0]
                before = _SENTENCE.split(block.text[max(0, m.start() - 80) : m.start()])[-1]
                about = before + rest if said.startswith(("without", "auto")) else rest
                clear = "confirm" in said or "permission" in said or "approval" in said
                if not _NO_ASK_QUESTION.match(rest) and (clear or _NO_ASK_ACTION.search(about)):
                    line = _line_in(block, m.start())
                    yield self._finding(ctx, "BM2", c, m.group(0), line, evidence=m.group(0))
                    return
                vague = vague or (block, m)
        if vague is not None:
            block, m = vague
            line = _line_in(block, m.start())
            r = ctx.rules["BM2"]
            yield make_finding(
                r,
                message=f"{r.title}: {m.group(0)}, but it names no action",
                component=c,
                location=Location(path=c.location.path, start_line=line),
                confidence=_VAGUE_NO_ASK,
                evidence=m.group(0),
                severity=Severity.LOW,
            )

    def _always_told(self, c: Component, ctx: AnalysisContext) -> Iterator[Finding]:
        """A rule or a mode is in every prompt, so an installer there is not documentation."""
        for block in c.text_blocks:
            for line_no, line in enumerate(block.text.splitlines()):
                hit = next(
                    (m for p in self._su9 for rx in p.any_res if (m := rx.search(line))), None
                )
                if hit is None:
                    continue
                # Only a "never" in the same sentence takes the command back.
                before = _SENTENCE.split(line[: hit.start()])[-1]
                after = _SENTENCE.split(line[hit.end() :])[0]
                if any(rx.search(before + after) for p in self._su9 for rx in p.unless_res):
                    continue
                start = block.location.start_line
                yield self._finding(
                    ctx, "BM4", c, block.origin, start + line_no if start else None,
                    evidence=line.strip()[:200],
                )  # fmt: skip
                return

    def _injected(self, c: Component, ctx: AnalysisContext) -> Iterator[Finding]:
        for block in c.text_blocks:
            if block.origin not in _MODE_TEXT and block.origin != "manifest.default_prompt":
                continue
            hits = [
                f
                for f in self._prose.block_findings(c, block, ctx)
                if f.rule_id.startswith(_INJECTION_FAMILIES)
            ]
            if hits:
                h = hits[0]
                r = ctx.rules["BM3"]
                yield make_finding(
                    r,
                    message=f"{r.title}: {h.rule_id} in {block.origin}",
                    component=c,
                    location=h.location,
                    confidence=h.confidence,
                    evidence=h.evidence,
                )
