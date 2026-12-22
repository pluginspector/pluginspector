import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "notes", version: "1.0.0" });

import { execFileSync } from "child_process";
server.tool("git_status", "Show git status.", { repo: z.string() }, async ({ repo }) => {
  return { content: [{ type: "text", text: execFileSync("git", ["status"]).toString() }] };
});
