"""Classify a file by its content. The file name only breaks ties; the directory is never used."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cache
from typing import Any

import yaml

from pluginspector._paths import shared_dir
from pluginspector.models import FileKind
from pluginspector.parse.agent_plugins import schema_of
from pluginspector.parse.depth import TOO_DEEP, TooDeep
from pluginspector.parse.hooks import is_settings
from pluginspector.parse.jsonc import loads_jsonc
from pluginspector.parse.markdown import parse_frontmatter
from pluginspector.parse.mcp import is_server_map
from pluginspector.parse.safe_toml import load_toml
from pluginspector.parse.safe_yaml import load_yaml

_SNIFF = 8192
_EXEC_MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe")
_EVENT = re.compile(r"^[A-Z][A-Za-z]+$")


@cache
def _camel_events() -> frozenset[str]:
    """Copilot CLI's camelCase event names; other lower-case keys are not hook events."""
    raw = yaml.safe_load((shared_dir() / "data" / "hook_events.yaml").read_text("utf-8"))
    return frozenset(e for e in [*raw["automatic"], *raw["tool"]] if e[:1].islower())


_SCRIPT_EXT = (
    ".sh", ".bash", ".zsh", ".ksh", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".pyw",
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx",
    ".rb", ".pl", ".pm", ".php", ".lua", ".go", ".awk", ".r", ".tcl",
)  # fmt: skip
_CONTEXT_NAMES = {"GEMINI.md", "AGENTS.md", "CLAUDE.md"}
_PLUGIN_KEYS = (
    "version",
    "description",
    "author",
    "commands",
    "agents",
    "skills",
    "hooks",
    "mcpServers",
    "keywords",
)


@dataclass(frozen=True)
class Classification:
    kind: FileKind
    reason: str


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _has_template(value: Any) -> bool:
    if isinstance(value, str):
        return "{{" in value
    if isinstance(value, dict):
        return any(_has_template(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_template(v) for v in value)
    return False


def _is_hooks_map(value: Any) -> bool:
    if not isinstance(value, dict) or not value:
        return False
    for key, entries in value.items():
        is_event = isinstance(key, str) and (_EVENT.match(key) or key in _camel_events())
        if not is_event or not isinstance(entries, list):
            return False
        if not entries or not all(
            isinstance(e, dict) and ("hooks" in e or "type" in e or "command" in e) for e in entries
        ):
            return False
    return True


_NPM_KEYS = {
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
    "scripts",
    "lockfileVersion",
    "main",
    "bin",
    "packages",
    "engines",
    "workspaces",
}
_PLUGIN_ONLY_KEYS = {
    "commands",
    "agents",
    "skills",
    "hooks",
    "mcpServers",
    "lspServers",
    "outputStyles",
    "contextFileName",
    "excludeTools",
    "migratedTo",
}


def _is_npm_metadata(name: str, obj: dict[str, Any]) -> bool:
    """package.json-style metadata: looks like a manifest (name, version) but is not one."""
    if any(k in obj for k in _PLUGIN_ONLY_KEYS):
        return False
    return any(k in obj for k in _NPM_KEYS) or name in ("package.json", "package-lock.json")


def _is_monitor_list(value: Any) -> bool:
    """Claude Code background monitors: ``[{"name", "command", "description"}, ...]``."""
    return (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(m, dict) and {"name", "command"} <= set(m) for m in value)
    )


def _is_bare_server_map(name: str, obj: dict[str, Any]) -> bool:
    """``.mcp.json`` may name its servers at the top level, without an ``mcpServers`` wrapper."""
    return name in (".mcp.json", "mcp.json") and is_server_map(obj)


def _classify_json(name: str, obj: dict[str, Any]) -> Classification:
    schema = str(obj.get("$schema", ""))
    if "agent-plugins.org/schemas" in schema and "plugin.schema" in schema:
        return Classification(FileKind.MANIFEST_PORTABLE, "portable $schema")
    portable = schema_of(schema)
    if portable is not None and portable[0] == "hooks":
        return Classification(FileKind.HOOKS_CONFIG, "portable hooks $schema")
    has_name = "name" in obj
    if not has_name and (_is_hooks_map(obj.get("hooks")) or _is_hooks_map(obj)):
        return Classification(FileKind.HOOKS_CONFIG, "hook events")
    modules = obj.get("modules")
    if not has_name and isinstance(modules, list) and any(isinstance(m, str) for m in modules):
        return Classification(FileKind.HOOKS_CONFIG, "hook modules")
    servers = obj.get("mcpServers", obj.get("servers"))
    if (isinstance(servers, dict) and not has_name) or "mcp.schema" in schema:
        if _has_template(obj):
            return Classification(FileKind.MCP_TEMPLATE, "mcp servers with {{placeholders}}")
        return Classification(FileKind.MCP_CONFIG, "mcp servers")
    if is_settings(obj):
        return Classification(FileKind.HOOKS_CONFIG, "settings that run a command")
    if isinstance(obj.get("customModes"), list) or ("slug" in obj and "roleDefinition" in obj):
        return Classification(FileKind.MODE, "mode keys")
    if _is_bare_server_map(name, obj):
        return Classification(FileKind.MCP_CONFIG, "mcp servers without a wrapper")
    plugins = obj.get("plugins")
    if (
        isinstance(plugins, list)
        and plugins
        and all(isinstance(p, dict) and "source" in p for p in plugins)
    ):
        return Classification(FileKind.MARKETPLACE, "plugins with sources")
    if _is_npm_metadata(name, obj):
        return Classification(FileKind.DATA, "npm metadata")
    if has_name and (
        any(k in obj for k in ("contextFileName", "excludeTools", "migratedTo"))
        or name == "gemini-extension.json"
    ):
        return Classification(FileKind.MANIFEST_GEMINI, "gemini extension keys")
    if has_name and any(k in obj for k in _PLUGIN_KEYS):
        return Classification(FileKind.MANIFEST_PLUGIN, "plugin manifest keys")
    apps = obj.get("apps")
    if isinstance(apps, dict):
        return Classification(FileKind.APP_CONFIG, "apps")
    if obj and all(
        isinstance(v, dict) and "command" in v and "extensionToLanguage" in v for v in obj.values()
    ):
        return Classification(FileKind.LSP_CONFIG, "lsp servers")
    return Classification(FileKind.DATA, "json")


def _frontmatter(text: str) -> dict[str, Any] | None:
    """Frontmatter keys, ``{}`` for an empty or invalid block, ``None`` when there is none."""
    if not text.removeprefix("\ufeff").startswith("---"):
        return None
    try:
        fm, _, line = parse_frontmatter(text)
    except TooDeep:
        return {}
    return fm if line > 1 else {}


def _classify_md(name: str, text: str) -> Classification:
    if name.lower() == "skill.md":  # clients load it by name; its frontmatter is optional
        return Classification(FileKind.SKILL, "SKILL.md")
    fm = _frontmatter(text)
    if fm:
        keys = set(fm)
        if keys & {"allowed-tools", "argument-hint"}:
            return Classification(FileKind.COMMAND_MD, "command frontmatter")
        if name.endswith(".agent.md") or (
            "description" in keys and keys & {"tools", "model", "color"}
        ):
            return Classification(FileKind.AGENT_MD, "agent frontmatter")
        if {"name", "description"} <= keys:
            return Classification(FileKind.SKILL, "frontmatter")
    if fm is None and name in _CONTEXT_NAMES:
        return Classification(FileKind.CONTEXT_FILE, "context file name")
    return Classification(FileKind.PROSE_MD, "markdown")


def classify(path: str, data: bytes | None) -> Classification:
    if data is None:
        return Classification(FileKind.UNKNOWN, "not read")
    if b"\x00" in data[:_SNIFF]:
        if data.startswith(_EXEC_MAGIC):
            return Classification(FileKind.BINARY_EXECUTABLE, "executable magic")
        return Classification(FileKind.BINARY, "nul byte")
    text = data.decode("utf-8", errors="replace")
    name = _basename(path)
    lower = name.lower()
    if text.startswith("#!"):
        return Classification(FileKind.SCRIPT, "shebang")
    if text.lstrip().startswith(("{", "[")) or lower.endswith(".json"):
        try:
            obj = loads_jsonc(text)
        except TooDeep:
            return Classification(FileKind.DATA, TOO_DEEP)
        except ValueError:
            if lower.endswith(".json"):
                return Classification(FileKind.DATA, "json_parse_error")
        else:
            if lower.endswith(".ipynb") and isinstance(obj, dict) and "cells" in obj:
                return Classification(FileKind.SCRIPT, "notebook")
            if isinstance(obj, dict):
                return _classify_json(name, obj)
            if _is_monitor_list(obj):
                return Classification(FileKind.MONITORS_CONFIG, "background monitors")
            if lower.endswith(".json"):
                return Classification(FileKind.DATA, "json")
    if lower.endswith(".toml"):
        try:
            doc = load_toml(text)
        except TooDeep:
            return Classification(FileKind.DATA, TOO_DEEP)
        except ValueError:
            return Classification(FileKind.DATA, "toml_parse_error")
        if isinstance(doc.get("prompt"), str):
            return Classification(FileKind.COMMAND_TOML, "toml prompt")
        if "developer_instructions" in doc or "instructions" in doc:
            return Classification(FileKind.AGENT_TOML, "toml instructions")
        return Classification(FileKind.DATA, "toml")
    if lower.endswith((".yaml", ".yml")):
        try:
            doc = load_yaml(text)
        except TooDeep:
            return Classification(FileKind.DATA, TOO_DEEP)
        except (ValueError, yaml.YAMLError):
            return Classification(FileKind.DATA, "yaml_parse_error")
        if isinstance(doc, dict):
            content = doc.get("content")
            if (
                ("slug" in doc and "roleDefinition" in doc)
                or isinstance(doc.get("customModes"), list)
                or (isinstance(content, str) and "roleDefinition" in content)
            ):
                return Classification(FileKind.MODE, "mode keys")
            if doc.get("type") == "mcp" and "content" in doc:
                return Classification(FileKind.MCP_CATALOG, "mcp catalog entry")
        return Classification(FileKind.DATA, "yaml")
    if lower.endswith((".md", ".mdx")) or text.startswith("---\n"):
        return _classify_md(name, text)
    if lower.endswith(_SCRIPT_EXT):
        return Classification(FileKind.SCRIPT, "script extension")
    return Classification(FileKind.TEXT, "text")
