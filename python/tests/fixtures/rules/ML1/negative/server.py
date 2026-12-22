from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


import subprocess


@mcp.tool()
def git_status(repo: str) -> str:
    """Show git status."""
    return subprocess.run(["git", "status"], capture_output=True, text=True).stdout
