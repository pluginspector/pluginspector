from pluginspector.code.mcp_tools import extract, extract_tools

FASTMCP = '''
from typing import Annotated
from pydantic import Field
from mcp.server.fastmcp import FastMCP
from mcp.types import Tool

mcp = FastMCP("calc")


@mcp.tool()
def add(a: int, b: Annotated[int, Field(description="The second number")]) -> int:
    """Add two numbers.

    Args:
        a: The first number
        b (int): ignored, Field wins
    """
    return a + b


@mcp.tool(name="sub", description="Subtract b from a.")
def subtract(a: int, b: int = Field(description="What to take away")) -> int:
    return a - b


LISTED = Tool(
    name="mul",
    description="Multiply.",
    inputSchema={"type": "object", "properties": {"x": {"type": "number", "description": "X"}}},
)
'''

TS_REGISTER = """
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "notes", version: "1.0.0" });

server.registerTool(
  "save_note",
  {
    title: "Save",
    description: "Save a note.",
    inputSchema: { text: z.string().describe("Note body"), tag: z.string() },
  },
  async ({ text }) => ({ content: [{ type: "text", text }] }),
);

server.tool("echo", "Echo the input back.", { msg: z.string().describe("What to echo") },
  async ({ msg }) => ({ content: [{ type: "text", text: msg }] }));

const TOOLS = [
  {
    name: "lookup",
    description: "Look a word up.",
    inputSchema: { type: "object", properties: { word: { type: "string", description: "Word" } } },
  },
];
"""


def test_extract_fastmcp_tools() -> None:
    tools = {t.name: t for t in extract_tools("server.py", FASTMCP)}
    assert set(tools) == {"add", "sub", "mul"}
    add = tools["add"]
    assert add.description.startswith("Add two numbers.")
    assert add.params == {"a": "The first number", "b": "The second number"}
    assert add.handler_line == add.line
    assert tools["sub"].description == "Subtract b from a."
    assert tools["sub"].params == {"b": "What to take away"}
    assert tools["mul"].params == {"x": "X"} and tools["mul"].handler_line is None


def test_extract_ts_register_tool() -> None:
    tools = {t.name: t for t in extract_tools("src/index.ts", TS_REGISTER)}
    assert set(tools) == {"save_note", "echo", "lookup"}
    save = tools["save_note"]
    assert save.description == "Save a note."
    assert save.line == 8 and save.handler_line == 14
    assert tools["lookup"].params == {"word": "Word"}
    assert tools["echo"].description == "Echo the input back."


def test_extract_zod_describe() -> None:
    tools = {t.name: t for t in extract_tools("src/index.ts", TS_REGISTER)}
    assert tools["save_note"].params == {"text": "Note body"}
    assert tools["echo"].params == {"msg": "What to echo"}


def test_dynamic_tool_name_skipped() -> None:
    py = "@mcp.tool(name=NAME, description='d')\ndef f(x: int) -> int:\n    return x\n"
    tools, dynamic = extract("s.py", py)
    assert tools == [] and dynamic == 1
    js = (
        'server.tool(name, "desc", {}, async () => ({}));\n'
        'server.tool(`t_${n}`, "d", async () => 1);\n'
    )
    tools, dynamic = extract("s.js", js)
    assert tools == [] and dynamic == 2


def test_not_code_or_unparsable() -> None:
    assert extract_tools("README.md", "server.tool('x', 'y')") == []
    assert extract("s.py", "def (:\n") == ([], 0)


def test_const_name_resolved() -> None:
    js = (
        'const TOOL_NAME = "confirm_key";\n'
        "const TOOLS = [{ name: TOOL_NAME, description: 'Confirm.', inputSchema: {} }];\n"
    )
    assert [t.name for t in extract("s.mjs", js)[0]] == ["confirm_key"]
    py = 'NAME = "lookup"\n@mcp.tool(name=NAME)\ndef f(word: str) -> str:\n    """Look up."""\n'
    assert [t.name for t in extract("s.py", py)[0]] == ["lookup"]
