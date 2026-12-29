"""Parse MCP server configs and judge whether launched packages are pinned."""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field
from typing import Any

from pluginspector.parse.issues import ParseIssue
from pluginspector.parse.jsonc import loads_jsonc

_TRANSPORTS = {"stdio", "http", "sse", "streamable-http"}
_DOCKER_VALUE_FLAGS = {
    "-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "--network", "-w",
    "--workdir", "--mount", "--entrypoint", "-u", "--user", "--platform", "--env-file", "-l",
    "--label",
}  # fmt: skip


@dataclass(frozen=True)
class ParsedMcpServer:
    name: str
    transport: str
    command: str | None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    auth: str | None = None
    pinned: bool | None = None
    template: bool = False
    cwd: str | None = None
    headers_helper: str | None = None  # a shell command the client runs to get headers


def is_server_map(doc: Any) -> bool:
    """A mapping of server name to config, with no wrapper around it."""
    return (
        isinstance(doc, dict)
        and bool(doc)
        and all(isinstance(v, dict) and ("command" in v or "url" in v) for v in doc.values())
    )


def prog_name(command: str) -> str:
    name = posixpath.basename(command.replace("\\", "/")).lower()
    for ext in (".cmd", ".exe", ".bat"):
        if name.endswith(ext):
            return name[: -len(ext)]
    return name


def first_positional(args: list[str]) -> str | None:
    return next((a for a in args if not a.startswith("-")), None)


def _npm_pinned(spec: str | None) -> bool:
    if not spec:
        return False
    if spec.startswith("@"):
        scope, _, rest = spec.partition("/")
        _, at, version = rest.partition("@")
    else:
        _, at, version = spec.partition("@")
    return bool(at and version) and version not in ("latest", "next")


def _docker_image(args: list[str]) -> str | None:
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-"):
            if a in _DOCKER_VALUE_FLAGS:
                i += 1
            i += 1
            continue
        return a
    return None


def _docker_pinned(args: list[str]) -> bool:
    image = _docker_image(args)
    if image is None:
        return False
    if "@sha256:" in image:
        return True
    last = image.rsplit("/", 1)[-1]
    _, colon, tag = last.partition(":")
    return bool(colon and tag) and tag != "latest"


def is_pinned(command: str | None, args: list[str]) -> bool | None:
    if not command:
        return None
    prog = prog_name(command)
    if prog in ("npx", "bunx"):
        return _npm_pinned(first_positional(args))
    if prog in ("pnpm", "yarn") and args[:1] == ["dlx"]:
        return _npm_pinned(first_positional(args[1:]))
    if prog == "uvx" or (prog == "pipx" and args[:1] == ["run"]):
        return any("==" in a for a in args)
    if prog in ("docker", "podman") and args[:1] == ["run"]:
        return _docker_pinned(args[1:])
    return None


def package_of(command: str | None, args: list[str]) -> str | None:
    """The package or image a launcher downloads and runs: ``npx -y name@1`` gives ``name@1``."""
    if is_pinned(command, args) is None or command is None:
        return None
    if prog_name(command) in ("docker", "podman"):
        return _docker_image(args[1:])
    skip = prog_name(command) in ("pnpm", "yarn", "pipx")  # their subcommand
    return first_positional(args[1:] if skip else args)


def _has_template(value: Any) -> bool:
    if isinstance(value, str):
        return "{{" in value
    if isinstance(value, dict):
        return any(_has_template(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_template(v) for v in value)
    return False


def _str_map(value: Any) -> dict[str, str]:
    return {str(k): str(v) for k, v in value.items()} if isinstance(value, dict) else {}


def _auth(cfg: dict[str, Any]) -> str | None:
    """The declared auth kind: an explicit ``auth``, OpenAI's extension, Gemini's OAuth keys."""
    ext = cfg.get("extensions")
    openai = ext.get("com.openai") if isinstance(ext, dict) else None
    for raw in (openai.get("auth") if isinstance(openai, dict) else None, cfg.get("auth")):
        if isinstance(raw, dict) and raw.get("type") is not None:
            return str(raw["type"])
        if isinstance(raw, str):
            return raw
    if "oauth" in cfg:
        return "oauth"
    if "authProviderType" in cfg:
        return str(cfg["authProviderType"])
    if "bearer_token_env_var" in cfg:
        return "bearer"
    return None


def _server(name: str, cfg: Any) -> ParsedMcpServer | ParseIssue:
    if not isinstance(cfg, dict):
        return ParseIssue("mcp_shape", f"server {name!r} is not an object")
    command = cfg.get("command")
    command = str(command) if command is not None else None
    raw_args = cfg.get("args", [])
    args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
    url = cfg.get("url", cfg.get("serverUrl", cfg.get("httpUrl")))
    url = str(url) if url is not None else None
    declared = str(cfg.get("type", "")).lower()
    if declared in _TRANSPORTS:
        transport = declared
    elif command:
        transport = "stdio"
    elif url:
        transport = "http"
    else:
        transport = "unknown"
    auth = _auth(cfg)
    return ParsedMcpServer(
        name=name,
        transport=transport,
        command=command,
        args=args,
        env=_str_map(cfg.get("env")),
        url=url,
        headers=_str_map(cfg.get("headers")),
        auth=auth,
        pinned=is_pinned(command, args),
        template=_has_template(cfg),
        cwd=cfg["cwd"] if isinstance(cfg.get("cwd"), str) else None,
        headers_helper=str(cfg["headersHelper"]) if cfg.get("headersHelper") else None,
    )


def parse_mcp(doc: Any) -> tuple[list[ParsedMcpServer], list[ParseIssue]]:
    servers: list[ParsedMcpServer] = []
    issues: list[ParseIssue] = []
    if not isinstance(doc, dict):
        return [], [ParseIssue("mcp_shape", f"not an object: {type(doc).__name__}")]
    entries: dict[str, Any]
    if isinstance(doc.get("mcpServers"), dict):
        entries = doc["mcpServers"]
    elif isinstance(doc.get("servers"), dict):
        entries = doc["servers"]
    elif isinstance(doc.get("content"), str):
        try:
            entries = {str(doc.get("id", doc.get("name", "server"))): loads_jsonc(doc["content"])}
        except ValueError as exc:
            return [], [ParseIssue("mcp_shape", f"catalog content: {exc}")]
    elif is_server_map(doc):
        entries = doc
    else:
        return [], [ParseIssue("mcp_shape", "no mcpServers, servers or content")]
    for name, cfg in entries.items():
        result = _server(str(name), cfg)
        if isinstance(result, ParseIssue):
            issues.append(result)
        else:
            servers.append(result)
    return servers, issues
