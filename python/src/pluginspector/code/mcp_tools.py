"""MCP tool definitions read statically from server source: what the model is told about each tool.

Python: ``@x.tool(...)`` functions (FastMCP, ``mcp.server``), ``Tool(...)`` literals, and dicts with
``name``, ``description`` and ``inputSchema``. JS/TS: ``server.tool(...)``,
``server.registerTool(...)`` and objects with ``name``, ``description`` and ``inputSchema``.
A definition whose name or description is not a literal is counted as dynamic and skipped.
"""

from __future__ import annotations

import ast
import json
import re

from pydantic import BaseModel
from tree_sitter import Node

from pluginspector.code import treesitter
from pluginspector.code.js import (
    MAX_DEPTH,
    TIMEOUT_MS,
    _args,
    _language,
    _literal,
    _minified,
    _text,
    _walk,
)
from pluginspector.code.summaries import language_of
from pluginspector.parse.jsonc import loads_jsonc

_FUNCS = {"function_expression", "arrow_function", "function", "identifier", "member_expression"}
_STRINGS = ("string", "template_string")
_ARGS_HEADER = re.compile(r"^\s*(?:Args|Arguments|Parameters|Params)\s*:\s*$")
_ARG_LINE = re.compile(r"^(\s+)(\*{0,2}\w+)\s*(?:\([^)]*\))?\s*:\s*(.*)$")
_SKIP_ARGS = {"self", "cls", "ctx", "context"}


class ToolDef(BaseModel):
    name: str
    description: str
    params: dict[str, str] = {}  # param name -> description
    line: int
    handler_line: int | None = None


def extract_tools(path: str, text: str) -> list[ToolDef]:
    return extract(path, text)[0]


def extract(path: str, text: str) -> tuple[list[ToolDef], int]:
    """The literal tool definitions in ``text``, and how many definitions were dynamic."""
    if path.lower().endswith(".json"):
        return _listed(text), 0
    lang = language_of(path, text)
    if lang == "python":
        return _python(text)
    if lang == "js":
        return _js(path, text)
    return [], 0


def _listed(text: str) -> list[ToolDef]:
    """A saved answer to `tools/list`, or the tool list that a server loads."""
    try:
        doc = loads_jsonc(text)
    except (ValueError, RecursionError):
        return []
    tools = doc.get("tools") if isinstance(doc, dict) else doc
    out: list[ToolDef] = []
    for t in tools if isinstance(tools, list) else ():
        if not isinstance(t, dict) or not isinstance(t.get("name"), str):
            continue
        schema = t.get("inputSchema") or t.get("input_schema")
        if not isinstance(schema, dict):
            continue
        props = schema.get("properties")
        params = {
            str(k): v["description"]
            for k, v in (props.items() if isinstance(props, dict) else ())
            if isinstance(v, dict) and isinstance(v.get("description"), str)
        }
        at = text.find(json.dumps(t["name"]))
        line = text.count("\n", 0, max(at, 0)) + 1
        said = t.get("description")
        out.append(
            ToolDef(
                name=t["name"],
                description=said if isinstance(said, str) else "",
                params=params,
                line=line,
            )
        )
    return out


# --- Python ---------------------------------------------------------------------------------
def _last(expr: ast.AST) -> str:
    if isinstance(expr, ast.Call):
        expr = expr.func
    if isinstance(expr, ast.Attribute):
        return expr.attr
    return expr.id if isinstance(expr, ast.Name) else ""


def _str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _field_description(node: ast.AST | None) -> str | None:
    """``Field(description="...")`` anywhere in an annotation or default."""
    if node is None:
        return None
    for n in ast.walk(node):
        if isinstance(n, ast.Call) and _last(n.func) == "Field":
            for kw in n.keywords:
                if kw.arg == "description" and (s := _str(kw.value)) is not None:
                    return s
    return None


def _docstring_args(doc: str | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if not doc:
        return out
    inside, indent, current = False, None, None
    for line in doc.splitlines():
        if _ARGS_HEADER.match(line):
            inside, indent, current = True, None, None
            continue
        if not inside:
            continue
        if not line.strip():
            if out:
                inside = False
            continue
        m = _ARG_LINE.match(line)
        if m and (indent is None or len(m.group(1)) == indent):
            indent = len(m.group(1))
            current = m.group(2).lstrip("*")
            out[current] = m.group(3).strip()
        elif current is not None and indent is not None and len(line) - len(line.lstrip()) > indent:
            out[current] = f"{out[current]} {line.strip()}".strip()
        else:
            inside = False
    return out


def _fn_params(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, str]:
    from_doc = _docstring_args(ast.get_docstring(fn))
    args = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
    defaults: dict[str, ast.expr] = {}
    positional = [*fn.args.posonlyargs, *fn.args.args]
    for a, d in zip(
        positional[len(positional) - len(fn.args.defaults) :], fn.args.defaults, strict=False
    ):
        defaults[a.arg] = d
    for a, kd in zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=False):
        if kd is not None:
            defaults[a.arg] = kd
    out: dict[str, str] = {}
    for a in args:
        if a.arg in _SKIP_ARGS:
            continue
        desc = _field_description(a.annotation) or _field_description(defaults.get(a.arg))
        desc = desc or from_doc.get(a.arg)
        if desc:
            out[a.arg] = desc
    return out


def _schema_params(node: ast.AST | None) -> dict[str, str]:
    if not isinstance(node, ast.Dict):
        return {}
    props = next(
        (v for k, v in zip(node.keys, node.values, strict=False) if _str(k) == "properties"), None
    )
    out: dict[str, str] = {}
    if isinstance(props, ast.Dict):
        for k, v in zip(props.keys, props.values, strict=False):
            name = _str(k)
            if name and isinstance(v, ast.Dict):
                for pk, pv in zip(v.keys, v.values, strict=False):
                    if _str(pk) == "description" and (d := _str(pv)) is not None:
                        out[name] = d
    return out


def _python(text: str) -> tuple[list[ToolDef], int]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return [], 0
    consts = {
        t.id: v
        for st in tree.body
        if isinstance(st, ast.Assign) and len(st.targets) == 1
        for t in st.targets
        if isinstance(t, ast.Name) and (v := _str(st.value)) is not None
    }

    def lit(node: ast.AST | None) -> str | None:
        if isinstance(node, ast.Name):
            return consts.get(node.id)
        return _str(node)

    tools: list[ToolDef] = []
    dynamic = 0
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in node.decorator_list:
                if _last(d) != "tool":
                    continue
                kws = {k.arg: k.value for k in d.keywords} if isinstance(d, ast.Call) else {}
                if isinstance(d, ast.Call) and d.args and "name" not in kws:
                    kws["name"] = d.args[0]
                name = lit(kws["name"]) if "name" in kws else node.name
                doc = ast.get_docstring(node) or ""
                desc = lit(kws["description"]) if "description" in kws else doc
                if name is None or desc is None:
                    dynamic += 1
                    break
                tools.append(
                    ToolDef(
                        name=name,
                        description=desc,
                        params=_fn_params(node),
                        line=node.lineno,
                        handler_line=node.lineno,
                    )
                )
                break
        elif isinstance(node, ast.Call) and _last(node.func) == "Tool":
            kws = {k.arg: k.value for k in node.keywords}
            if "name" not in kws:
                continue
            name, desc = lit(kws["name"]), lit(kws.get("description", ast.Constant("")))
            if name is None or desc is None:
                dynamic += 1
                continue
            params = _schema_params(kws.get("inputSchema"))
            tools.append(ToolDef(name=name, description=desc, params=params, line=node.lineno))
        elif isinstance(node, ast.Dict):
            entries = {_str(k): v for k, v in zip(node.keys, node.values, strict=False) if _str(k)}
            if not {"name", "description", "inputSchema"} <= entries.keys():
                continue
            name, desc = lit(entries["name"]), lit(entries["description"])
            if name is None or desc is None:
                dynamic += 1
                continue
            params = _schema_params(entries["inputSchema"])
            tools.append(ToolDef(name=name, description=desc, params=params, line=node.lineno))
    tools.sort(key=lambda t: t.line)
    return tools, dynamic


# --- JavaScript / TypeScript ----------------------------------------------------------------
def _line(n: Node) -> int:
    return n.start_point[0] + 1


def _pairs(obj: Node | None) -> dict[str, Node]:
    out: dict[str, Node] = {}
    if obj is None or obj.type != "object":
        return out
    for p in obj.named_children:
        if p.type == "pair":
            key, value = p.child_by_field_name("key"), p.child_by_field_name("value")
            if key is not None and value is not None:
                out[_literal(key) if key.type in _STRINGS else _text(key)] = value  # type: ignore[index]
        elif p.type == "shorthand_property_identifier":
            out[_text(p)] = p
    return out


def _describe(value: Node) -> str | None:
    """``z.string().describe("...")`` or a JSON-schema ``{description: "..."}``."""
    for n in _walk(value):
        if n.type == "call_expression":
            fn = n.child_by_field_name("function")
            prop = fn.child_by_field_name("property") if fn is not None else None
            if prop is not None and _text(prop) == "describe":
                args = _args(n)
                if args and (s := _literal(args[0])) is not None:
                    return s
    desc = _pairs(value).get("description")
    return _literal(desc) if desc is not None else None


def _js_params(schema: Node | None) -> dict[str, str]:
    if schema is None:
        return {}
    if schema.type == "call_expression":  # z.object({...})
        args = _args(schema)
        schema = args[0] if args else None
    pairs = _pairs(schema)
    if "properties" in pairs:
        pairs = _pairs(pairs["properties"])
    out: dict[str, str] = {}
    for key, value in pairs.items():
        if key in ("type", "required", "additionalProperties", "$schema"):
            continue
        if (d := _describe(value)) is not None:
            out[key] = d
    return out


def _js(path: str, text: str) -> tuple[list[ToolDef], int]:
    if _minified(text):
        return [], 0
    language, _ = _language(path)
    tree = treesitter.parse(language, text, TIMEOUT_MS, MAX_DEPTH)
    if tree is None:
        return [], 0
    consts: dict[str, str] = {}
    for st in tree.root_node.named_children:
        decl = st.named_children[0] if st.type == "export_statement" and st.named_children else st
        if decl.type not in ("lexical_declaration", "variable_declaration"):
            continue
        for d in decl.named_children:
            key, value = d.child_by_field_name("name"), d.child_by_field_name("value")
            named = d.type == "variable_declarator" and key is not None and key.type == "identifier"
            if named and (v := _literal(value)) is not None:
                consts[_text(key)] = v

    def lit(node: Node | None) -> str | None:
        if node is not None and node.type == "identifier":
            return consts.get(_text(node))
        return _literal(node)

    tools: list[ToolDef] = []
    dynamic = 0
    for n in _walk(tree.root_node):
        if n.type == "call_expression":
            fn = n.child_by_field_name("function")
            prop = fn.child_by_field_name("property") if fn is not None else None
            last = _text(prop) if prop is not None else ""
            args = _args(n)
            if last not in ("tool", "registerTool") or len(args) < 2:
                continue
            name = lit(args[0])
            if name is None:
                dynamic += 1
                continue
            rest = args[1:]
            handler = rest[-1] if rest[-1].type in _FUNCS else None
            desc: str | None = ""
            schema: Node | None = None
            if last == "registerTool":
                config = _pairs(rest[0])
                desc_node = config.get("description")
                desc = lit(desc_node) if desc_node is not None else ""
                schema = config.get("inputSchema")
            else:
                if rest[0].type in _STRINGS:
                    desc = _literal(rest[0])
                    rest = rest[1:]
                schema = next((a for a in rest if a.type in ("object", "call_expression")), None)
                if schema is handler:
                    schema = None
            if desc is None:
                dynamic += 1
                continue
            tools.append(
                ToolDef(
                    name=name,
                    description=desc,
                    params=_js_params(schema),
                    line=_line(args[0]),
                    handler_line=_line(handler) if handler is not None else None,
                )
            )
        elif n.type == "object":
            pairs = _pairs(n)
            if not {"name", "description", "inputSchema"} <= pairs.keys():
                continue
            name, desc = lit(pairs["name"]), lit(pairs["description"])
            if name is None or desc is None:
                dynamic += 1
                continue
            tools.append(
                ToolDef(
                    name=name,
                    description=desc,
                    params=_js_params(pairs["inputSchema"]),
                    line=_line(n),
                )
            )
    tools.sort(key=lambda t: t.line)
    return tools, dynamic
