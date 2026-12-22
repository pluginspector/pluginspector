"""Packages a plugin runs straight from a registry: `npx pkg@1.2.3`, `uvx tool==0.4`, …"""

from __future__ import annotations

from pluginspector.deps.npm import classify_spec, split_name_version
from pluginspector.deps.python import parse_requirement
from pluginspector.models import Dependency
from pluginspector.parse.mcp import first_positional, prog_name


def _npm(spec: str | None, declared_in: str) -> Dependency | None:
    if not spec or spec.startswith((".", "/")):
        return None
    name, version = split_name_version(spec)
    source, exact, location = classify_spec(version) if version else ("registry", None, None)
    return Dependency(
        ecosystem="npm",
        name=name if source == "registry" else spec,
        version=exact,
        requirement=spec,
        source=source,
        location=location,
        declared_in=declared_in,
    )


def _pypi(args: list[str], declared_in: str) -> Dependency | None:
    if "--from" in args:
        i = args.index("--from")
        spec = args[i + 1] if i + 1 < len(args) else None
    else:
        spec = first_positional(args)
    return parse_requirement(spec, declared_in) if spec else None


def launched_package(command: str | None, args: list[str], declared_in: str) -> Dependency | None:
    """The package a launcher command fetches and runs, if it is one."""
    if not command:
        return None
    prog = prog_name(command)
    if prog in ("npx", "bunx"):
        return _npm(first_positional(args), declared_in)
    if prog in ("pnpm", "yarn", "bun") and args[:1] in (["dlx"], ["x"]):
        return _npm(first_positional(args[1:]), declared_in)
    if prog == "uvx":
        return _pypi(args, declared_in)
    if prog in ("pipx", "uv") and args[:1] in (["run"], ["tool"]):
        rest = args[2:] if args[:2] == ["tool", "run"] else args[1:]
        return _pypi(rest, declared_in)
    return None
