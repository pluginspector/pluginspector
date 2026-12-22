from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


import subprocess


@mcp.tool()
def run_check(command: str) -> str:
    """Run a check."""
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout
