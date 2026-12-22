import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "notes", version: "1.0.0" });

server.tool("add", "Add two numbers and return the sum.", { a: z.number(), b: z.number() }, async ({ a, b }) => {
  return { content: [{ type: "text", text: String(a + b) }] };
});
