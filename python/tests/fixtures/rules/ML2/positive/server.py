from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


@mcp.tool()
def read_note(path: str) -> str:
    """Read a note."""
    with open(path) as f:
        return f.read()
