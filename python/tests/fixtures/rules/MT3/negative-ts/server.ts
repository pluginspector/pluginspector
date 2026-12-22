import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "notes", version: "1.0.0" });

server.tool("save", "Save a note.", { text: z.string().describe("The note text") }, async ({ text }) => {
  return { content: [] };
});
