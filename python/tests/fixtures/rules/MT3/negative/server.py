from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


from typing import Annotated
from pydantic import Field


@mcp.tool()
def save(text: Annotated[str, Field(description="The note text")]) -> str:
    """Save a note."""
    return text
