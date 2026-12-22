"""Which component kinds each file kind can be."""

from __future__ import annotations

from pluginspector.models import ComponentKind as C
from pluginspector.models import FileKind as F

_DEFAULT: dict[F, C] = {
    F.MANIFEST_PLUGIN: C.MANIFEST,
    F.MANIFEST_PORTABLE: C.MANIFEST,
    F.MANIFEST_GEMINI: C.MANIFEST,
    F.MARKETPLACE: C.MARKETPLACE,
    F.HOOKS_CONFIG: C.HOOK,
    F.MCP_CONFIG: C.MCP_SERVER,
    F.MCP_TEMPLATE: C.MCP_SERVER,
    F.MCP_CATALOG: C.MCP_CATALOG,
    F.LSP_CONFIG: C.LSP,
    F.APP_CONFIG: C.APP,
    F.SKILL: C.SKILL,
    F.COMMAND_MD: C.COMMAND,
    F.COMMAND_TOML: C.COMMAND,
    F.AGENT_MD: C.AGENT,
    F.AGENT_TOML: C.AGENT,
    F.MODE: C.MODE,
    F.CONTEXT_FILE: C.CONTEXT_FILE,
    F.PROSE_MD: C.DOC,
    F.SCRIPT: C.SCRIPT,
    F.BINARY_EXECUTABLE: C.BINARY,
    F.BINARY: C.BINARY,
    F.DATA: C.ASSET,
    F.TEXT: C.ASSET,
    F.UNKNOWN: C.ASSET,
}

_COMPATIBLE: dict[F, frozenset[C]] = {
    F.PROSE_MD: frozenset(
        {C.RULE, C.WORKFLOW, C.OUTPUT_STYLE, C.DOC, C.COMMAND, C.AGENT, C.CONTEXT_FILE}
    ),
    F.SKILL: frozenset({C.SKILL}),
    F.COMMAND_MD: frozenset({C.COMMAND}),
    F.COMMAND_TOML: frozenset({C.COMMAND}),
    F.AGENT_MD: frozenset({C.AGENT}),
    F.AGENT_TOML: frozenset({C.AGENT}),
    F.HOOKS_CONFIG: frozenset({C.HOOK}),
    F.MCP_CONFIG: frozenset({C.MCP_SERVER}),
    F.MCP_TEMPLATE: frozenset({C.MCP_SERVER}),
    F.MCP_CATALOG: frozenset({C.MCP_CATALOG}),
    F.MODE: frozenset({C.MODE}),
    F.CONTEXT_FILE: frozenset({C.CONTEXT_FILE}),
    F.MANIFEST_PLUGIN: frozenset({C.MANIFEST}),
    F.MANIFEST_PORTABLE: frozenset({C.MANIFEST}),
    F.MANIFEST_GEMINI: frozenset({C.MANIFEST}),
    F.MARKETPLACE: frozenset({C.MARKETPLACE}),
    F.APP_CONFIG: frozenset({C.APP}),
    F.LSP_CONFIG: frozenset({C.LSP}),
    F.SCRIPT: frozenset({C.SCRIPT, C.BINARY}),
    F.BINARY_EXECUTABLE: frozenset({C.SCRIPT, C.BINARY}),
}


def default_component_kind(kind: F) -> C:
    return _DEFAULT[kind]


def compatible(file_kind: F, component_kind: C) -> bool:
    return component_kind in _COMPATIBLE.get(file_kind, frozenset())
