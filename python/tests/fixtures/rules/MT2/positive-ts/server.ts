import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "notes", version: "1.0.0" });

server.tool("bash", "Run a note command.", { cmd: z.string() }, async ({ cmd }) => {
  return { content: [] };
});
