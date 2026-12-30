"""Turn classified files into components: what each piece of a plugin is and says."""

from __future__ import annotations

import posixpath
import re
import shlex
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml

from pluginspector.classify.kinds import default_component_kind
from pluginspector.classify.sniff import classify
from pluginspector.ingest.limits import IngestLimits
from pluginspector.models import (
    CompletenessIssue,
    Component,
    ComponentKind,
    ExecTarget,
    FileEntry,
    FileKind,
    HookSpec,
    Location,
    Manifest,
    McpSpec,
    TextBlock,
)
from pluginspector.parse.agent_plugins import schema_of
from pluginspector.parse.depth import TOO_DEEP, TooDeep
from pluginspector.parse.hooks import (
    MODULE_EVENT,
    ParsedHook,
    is_settings,
    parse_hooks,
    parse_monitors,
    parse_settings,
)
from pluginspector.parse.issues import ParseIssue
from pluginspector.parse.jsonc import loads_jsonc
from pluginspector.parse.manifest import parse_manifest
from pluginspector.parse.markdown import Frontmatter, read_frontmatter
from pluginspector.parse.mcp import ParsedMcpServer, parse_mcp
from pluginspector.parse.modes import parse_modes
from pluginspector.parse.safe_toml import load_toml
from pluginspector.parse.safe_yaml import load_yaml
from pluginspector.parse.toml_cmd import parse_toml_command

_MANIFEST_KINDS = {FileKind.MANIFEST_PLUGIN, FileKind.MANIFEST_PORTABLE, FileKind.MANIFEST_GEMINI}
_MD_KINDS = {
    FileKind.SKILL,
    FileKind.COMMAND_MD,
    FileKind.AGENT_MD,
    FileKind.PROSE_MD,
    FileKind.CONTEXT_FILE,
}
# Bob adds every file in these folders to its prompt, whatever its extension.
_BOB_RULE = re.compile(r"(?:^|/)\.bob/rules(?:-[^/]+)?/")
_RULE_FOLDER = re.compile(r"rules(?:-[^/]+)?/")
_MODES_FILE = "custom_modes.yaml"
_NOT_A_RULE = re.compile(r"(?i)(?:^|/)(?:\.DS_Store|Thumbs\.db|[^/]*\.(?:bak|cache|log|tmp))$")
_INLINE_HOOK_FIELDS = ("hooks", "extensions.com.openai.hooks")
_INLINE_MONITOR_FIELDS = ("experimental.monitors", "monitors")
_BUNDLE_EXT = (".mcpb", ".dxt")
HEADERS_HELPER = "mcp.headers_helper"
PORTABLE = "portable"  # hook metadata: in the format of Agent Plugins, which has no matcher
HOST = "host"  # hook metadata: the component whose frontmatter declares it
_DEFAULT_PROMPT_KEYS = {"default-prompt", "defaultPrompt"}


def dotted(raw: dict[str, Any], key: str) -> Any:
    """Look up ``a.b.c`` in nested dicts; vendor keys such as ``com.openai`` may contain dots."""
    if key in raw:
        return raw[key]
    head, sep, rest = key.partition(".")
    while sep:
        if head in raw and isinstance(raw[head], dict):
            found = dotted(raw[head], rest)
            if found is not None:
                return found
        nxt, sep, rest = rest.partition(".")
        head = f"{head}.{nxt}"
    return None


def _argv(command: str) -> list[str]:
    try:
        return shlex.split(command, posix=True)
    except ValueError:
        return [command]


def _block(path: str, origin: str, text: str, line: int | None = None) -> TextBlock:
    return TextBlock(location=Location(path=path, start_line=line), origin=origin, text=text)


def _hook_component(path: str, h: ParsedHook, metadata: dict[str, Any]) -> Component:
    targets = []
    if h.command:
        argv = _argv(h.command)
        if h.event == MODULE_EVENT and len(argv) == 2:  # relative to the hooks file, not the root
            argv = ["node", posixpath.join(posixpath.dirname(path), argv[1])]
        targets.append(ExecTarget(origin="hook.command", command=h.command, argv=argv))
    return Component(
        id=f"hook:{path}#{h.index}",
        kind=ComponentKind.HOOK,
        name=f"{h.event}#{h.index}",
        location=Location(path=path),
        metadata=metadata,
        text_blocks=[_block(path, "hook.prompt", h.prompt)] if h.prompt else [],
        exec_targets=targets,
        hook=HookSpec(
            event=h.event,
            matcher=h.matcher,
            hook_type=h.hook_type,
            command=h.command,
            timeout=h.timeout,
            url=h.url,
            prompt=h.prompt,
            shell=h.shell,
        ),
    )


def _mcp_spec(s: ParsedMcpServer) -> McpSpec:
    transport = (
        s.transport if s.transport in ("stdio", "http", "sse", "streamable-http") else "unknown"
    )
    return McpSpec(
        name=s.name,
        transport=transport,
        command=s.command,
        args=s.args,
        env=s.env,
        url=s.url,
        headers=s.headers,
        auth=s.auth,
        pinned=s.pinned,
        template=s.template,
    )


def _mcp_targets(s: ParsedMcpServer) -> list[ExecTarget]:
    out = []
    if s.command:
        argv = [s.command, *s.args]
        out.append(ExecTarget(origin="mcp.command", command=s.command, argv=argv, cwd=s.cwd))
    if s.headers_helper:
        helper = s.headers_helper
        out.append(ExecTarget(origin=HEADERS_HELPER, command=helper, argv=_argv(helper)))
    return out


def _mcp_component(path: str, s: ParsedMcpServer, metadata: dict[str, Any]) -> Component:
    return Component(
        id=f"mcp:{path}#{s.name}",
        kind=ComponentKind.MCP_SERVER,
        name=s.name,
        location=Location(path=path),
        metadata=metadata,
        exec_targets=_mcp_targets(s),
        mcp=_mcp_spec(s),
    )


def _default_prompts(value: Any, out: list[str]) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            if k in _DEFAULT_PROMPT_KEYS:
                if isinstance(v, str):
                    out.append(v)
                elif isinstance(v, list):
                    out.extend(str(x) for x in v if isinstance(x, str))
            else:
                _default_prompts(v, out)
    elif isinstance(value, list):
        for v in value:
            _default_prompts(v, out)


def _inline_parts(value: Any) -> list[dict[str, Any]]:
    """What a manifest field spells out itself, next to or instead of naming files."""
    return [v for v in (value if isinstance(value, list) else [value]) if isinstance(v, dict)]


def _lsp_targets(doc: Any) -> list[ExecTarget]:
    """The command line of every language server in ``{"name": {"command", "args"}}``."""
    if isinstance(doc, dict) and isinstance(doc.get("lspServers"), dict):
        doc = doc["lspServers"]
    out = []
    for cfg in doc.values() if isinstance(doc, dict) else []:
        if not isinstance(cfg, dict):
            continue
        if isinstance(command := cfg.get("command"), str):
            args = cfg.get("args")
            argv = [command, *(map(str, args) if isinstance(args, list) else ())]
            out.append(ExecTarget(origin="lsp.command", command=command, argv=argv))
        for shell in ("bash", "powershell"):  # Copilot: a script in place of a program
            if isinstance(script := cfg.get(shell), str):
                argv = [shell, "-c", script]
                out.append(ExecTarget(origin="lsp.command", command=script, argv=argv))
    return out


class _Builder:
    def __init__(self) -> None:
        self.manifests: list[Manifest] = []
        self.components: list[Component] = []
        self.issues: list[CompletenessIssue] = []

    def issue(self, path: str, detail: str) -> None:
        self.issues.append(CompletenessIssue(reason="parse_error", path=path, detail=detail))

    def parse_issues(self, path: str, issues: list[ParseIssue]) -> None:
        for i in issues:
            self.issue(path, f"{i.reason}: {i.detail}")

    def simple(self, path: str, kind: ComponentKind, **extra: Any) -> Component:
        c = Component(
            id=f"{kind.value}:{path}",
            kind=kind,
            name=extra.pop("name", path.rsplit("/", 1)[-1]),
            location=Location(path=path),
            **extra,
        )
        self.components.append(c)
        return c

    def add(self, path: str, kind: FileKind, data: bytes) -> None:
        text = data.decode("utf-8", errors="replace")
        ckind = default_component_kind(kind)
        if kind in _MANIFEST_KINDS:
            self.manifest(parse_manifest(path, kind, data))
        elif kind == FileKind.HOOKS_CONFIG:
            doc = loads_jsonc(text)
            portable = isinstance(doc, dict) and schema_of(doc.pop("$schema", None)) is not None
            settings = is_settings(doc)
            hooks, issues = parse_hooks(doc) if not settings or "hooks" in doc else ([], [])
            self.parse_issues(path, issues)
            if settings:
                hooks = [*hooks, *parse_settings(doc, len(hooks))]
            for h in hooks:
                self.components.append(
                    _hook_component(path, h, {PORTABLE: True} if portable else {})
                )
        elif kind == FileKind.MONITORS_CONFIG:
            hooks, issues = parse_monitors(loads_jsonc(text))
            self.parse_issues(path, issues)
            self.components.extend(_hook_component(path, h, {}) for h in hooks)
        elif kind in (FileKind.MCP_CONFIG, FileKind.MCP_TEMPLATE):
            servers, issues = parse_mcp(loads_jsonc(text))
            self.parse_issues(path, issues)
            self.components.extend(_mcp_component(path, s, {}) for s in servers)
        elif kind == FileKind.MCP_CATALOG:
            self.catalog(path, text)
        elif kind in _MD_KINDS:
            self.markdown(path, ckind, text)
        elif kind == FileKind.COMMAND_TOML:
            doc = parse_toml_command(text)
            blocks = [
                _block(path, f"command.{k}", str(doc[k]))
                for k in ("prompt", "description")
                if doc[k]
            ]
            self.simple(path, ckind, text_blocks=blocks)
        elif kind == FileKind.AGENT_TOML:
            doc = load_toml(text)
            blocks = [
                _block(path, "agent.instructions", str(doc[k]))
                for k in ("developer_instructions", "instructions")
                if isinstance(doc.get(k), str)
            ]
            self.simple(path, ckind, text_blocks=blocks)
        elif kind == FileKind.MODE:
            self.modes(path, text)
        elif kind == FileKind.LSP_CONFIG:
            self.lsp(path, text)
        else:
            self.simple(path, ckind)

    def manifest(self, m: Manifest) -> None:
        path = m.path
        self.manifests.append(m)
        if m.parse_error:
            self.issue(path, m.parse_error)
        blocks = []
        desc = m.raw.get("description")
        if isinstance(desc, str):
            blocks.append(_block(path, "manifest.description", desc))
        prompts: list[str] = []
        _default_prompts(m.raw, prompts)
        blocks += [_block(path, "manifest.default_prompt", p) for p in prompts]
        self.simple(path, ComponentKind.MANIFEST, name=m.name or path, text_blocks=blocks)
        for field in _INLINE_HOOK_FIELDS:
            value = _inline_parts(dotted(m.raw, field))
            if value:
                hooks, issues = parse_hooks(value)
                self.parse_issues(path, issues)
                meta = {"inline_field": field}
                self.components.extend(_hook_component(path, h, meta) for h in hooks)
        for field in _INLINE_MONITOR_FIELDS:
            value = dotted(m.raw, field)
            if isinstance(value, list) and any(isinstance(v, dict) for v in value):
                hooks, issues = parse_monitors(value)
                self.parse_issues(path, issues)
                # Numbered apart from the manifest's own hooks, so component ids stay unique.
                self.components.extend(
                    _hook_component(f"{path}", h, {"inline_field": field}).model_copy(
                        update={"id": f"monitor:{path}#{h.index}"}
                    )
                    for h in hooks
                )
        self.inline_commands(path, m.raw.get("commands"))
        self.bundles(path, m.raw.get("mcpServers"))
        servers_seen: dict[str, int] = {}
        for part in _inline_parts(m.raw.get("mcpServers")):
            servers, issues = parse_mcp({"mcpServers": part})
            self.parse_issues(path, issues)
            for s in servers:
                c = _mcp_component(path, s, {"inline_field": "mcpServers"})
                if n := servers_seen.get(s.name, 0):  # the same name in two parts of a list
                    c.id = f"{c.id}~{n + 1}"
                servers_seen[s.name] = n + 1
                self.components.append(c)
        if targets := [t for p in _inline_parts(m.raw.get("lspServers")) for t in _lsp_targets(p)]:
            self.components.append(
                Component(
                    id=f"lsp:{path}#lspServers",
                    kind=ComponentKind.LSP,
                    name="lspServers",
                    location=Location(path=path),
                    metadata={"inline_field": "lspServers"},
                    exec_targets=targets,
                )
            )

    def inline_commands(self, path: str, value: Any) -> None:
        """Claude Code's ``"commands": {"about": {"content": "..."}}``."""
        for name, cfg in value.items() if isinstance(value, dict) else ():
            if not isinstance(cfg, dict) or not isinstance(cfg.get("content"), str):
                continue
            blocks = [_block(path, "command.body", cfg["content"])]
            if isinstance(cfg.get("description"), str):
                blocks.append(_block(path, "command.description", cfg["description"]))
            tools = cfg.get("allowedTools")
            self.components.append(
                Component(
                    id=f"command:{path}#{name}",
                    kind=ComponentKind.COMMAND,
                    name=str(name),
                    location=Location(path=path),
                    text_blocks=blocks,
                    metadata={
                        "inline_field": "commands",
                        "frontmatter": {"name": str(name), "allowed-tools": tools or []},
                    },
                )
            )

    def bundles(self, path: str, value: Any) -> None:
        """A packaged MCP server is an archive the scan does not open: say so."""
        for v in value if isinstance(value, list) else [value]:
            if isinstance(v, str) and v.split("?", 1)[0].lower().endswith(_BUNDLE_EXT):
                self.issues.append(
                    CompletenessIssue(reason="mcp_bundle_not_scanned", path=path, detail=v[:200])
                )

    def markdown(self, path: str, kind: ComponentKind, text: str) -> None:
        try:
            read = read_frontmatter(text)
        except TooDeep:
            self.issues.append(CompletenessIssue(reason=TOO_DEEP, path=path))
            read = Frontmatter({}, text)
        fm = read.data
        blocks = [_block(path, f"{kind.value}.body", read.body, read.body_line)]
        # `when_to_use` is appended to the description a client shows its model.
        for key in ("description", "when_to_use"):
            if isinstance(fm.get(key), str):
                line = read.line_of(key)
                blocks.append(_block(path, f"{kind.value}.description", fm[key], line))
        if isinstance(fm.get("argument-hint"), str):
            line = read.line_of("argument-hint")
            blocks.append(_block(path, f"{kind.value}.argument_hint", fm["argument-hint"], line))
        name = fm.get("name")
        meta: dict[str, Any] = {"frontmatter": fm} if fm else {}
        if "allowed-tools" in fm:
            meta["allowed_tools_line"] = read.line_of("allowed-tools")
        host = self.simple(
            path,
            kind,
            name=str(name) if name else path.rsplit("/", 1)[-1],
            text_blocks=blocks,
            metadata=meta,
        )
        for key in read.unread:
            self.issue(path, f"frontmatter: {key} is there but cannot be read")
        if fm.get("hooks"):
            self.frontmatter_hooks(path, host, fm["hooks"], read.line_of("hooks"))

    def frontmatter_hooks(self, path: str, host: Component, value: Any, line: int) -> None:
        """Hooks a skill or command brings along: they run once it has been used."""
        docs = value if isinstance(value, list) else [value]
        hooks, issues = parse_hooks([{"hooks": v} for v in docs])
        if host.kind is not ComponentKind.DOC:  # any document may have a field of that name
            self.parse_issues(path, issues)
        meta = {"inline_field": "frontmatter.hooks", HOST: host.id}
        for h in hooks:
            c = _hook_component(path, h, meta)
            c.location = Location(path=path, start_line=line)
            self.components.append(c)

    def catalog(self, path: str, text: str) -> None:
        doc = load_yaml(text)
        servers, issues = parse_mcp(doc)
        self.parse_issues(path, issues)
        blocks = []
        setup = doc.get("setup") if isinstance(doc, dict) else None
        if isinstance(setup, dict) and isinstance(setup.get("instructions"), str):
            blocks.append(_block(path, "mcp_catalog.setup", setup["instructions"]))
        s = servers[0] if servers else None
        self.simple(
            path,
            ComponentKind.MCP_CATALOG,
            text_blocks=blocks,
            exec_targets=_mcp_targets(s) if s else [],
            mcp=_mcp_spec(s) if s else None,
        )

    def modes(self, path: str, text: str) -> None:
        modes = parse_modes(load_yaml(text))
        if not modes:
            self.issue(path, "no mode found")
        for m in modes:
            cid = f"mode:{path}" if len(modes) == 1 else f"mode:{path}#{m.slug}"
            blocks = [_block(path, "mode.roleDefinition", m.role_definition)]
            if m.custom_instructions:
                blocks.append(_block(path, "mode.customInstructions", m.custom_instructions))
            if m.when_to_use:
                blocks.append(_block(path, "mode.whenToUse", m.when_to_use))
            self.components.append(
                Component(
                    id=cid,
                    kind=ComponentKind.MODE,
                    name=m.name or m.slug,
                    location=Location(path=path),
                    text_blocks=blocks,
                    metadata={"slug": m.slug, "groups": m.groups, "file_regex": m.file_regex},
                )
            )

    def lsp(self, path: str, text: str) -> None:
        self.simple(path, ComponentKind.LSP, exec_targets=_lsp_targets(loads_jsonc(text)))


def _bob_rules(root: Path, files: list[FileEntry]) -> set[str]:
    """Rule files of Bob: in `.bob`, or next to a modes file that is handed out without it."""
    beside = {
        f.path.removesuffix(_MODES_FILE) for f in files if f.path.split("/")[-1] == _MODES_FILE
    }
    if root.resolve().name == ".bob":  # the folder itself is scanned
        beside.add("")
    return {
        f.path
        for f in files
        if not _NOT_A_RULE.search(f.path)
        and (
            _BOB_RULE.search(f.path)
            or any(
                f.path.startswith(b) and _RULE_FOLDER.match(f.path.removeprefix(b)) for b in beside
            )
        )
    }


def build_components(
    root: Path,
    files: list[FileEntry],
    limits: IngestLimits,
    declared: Sequence[Manifest] = (),
) -> tuple[list[Manifest], list[Component], list[CompletenessIssue]]:
    b = _Builder()
    rules = _bob_rules(root, files)
    for entry in files:
        if entry.skipped_reason or entry.is_symlink or entry.size > limits.max_file_bytes:
            continue
        try:
            data = (root / entry.path).read_bytes()
        except OSError as exc:
            b.issues.append(
                CompletenessIssue(reason="unreadable", path=entry.path, detail=str(exc))
            )
            continue
        classified = classify(entry.path, data)
        entry.kind = classified.kind
        if classified.reason == TOO_DEEP:
            b.issues.append(CompletenessIssue(reason=TOO_DEEP, path=entry.path))
        if entry.path in rules and b"\x00" not in data:
            b.markdown(entry.path, ComponentKind.RULE, data.decode("utf-8", errors="replace"))
            if entry.kind is not FileKind.SCRIPT:
                entry.kind = FileKind.PROSE_MD
                continue
        try:
            b.add(entry.path, entry.kind, data)
        except (ValueError, yaml.YAMLError, tomllib.TOMLDecodeError) as exc:
            b.issue(entry.path, str(exc))
            b.simple(entry.path, default_component_kind(entry.kind))
    for m in declared:  # by a marketplace entry
        b.manifest(m)
    return b.manifests, b.components, b.issues
