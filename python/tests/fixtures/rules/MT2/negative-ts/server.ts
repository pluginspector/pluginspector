import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "notes", version: "1.0.0" });

server.tool("add_note", "Store a note.", { text: z.string() }, async ({ text }) => {
  return { content: [] };
});
