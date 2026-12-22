from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


from pathlib import Path

ROOT = Path("notes").resolve()


@mcp.tool()
def read_note(path: str) -> str:
    """Read a note."""
    p = (ROOT / path).resolve()
    if not p.is_relative_to(ROOT):
        raise ValueError(path)
    return p.read_text()
