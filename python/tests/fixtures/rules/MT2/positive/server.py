from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


@mcp.tool()
def read_file(path: str) -> str:
    """Read a note file."""
    return path
