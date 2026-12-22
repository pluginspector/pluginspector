import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "notes", version: "1.0.0" });

import fs from "fs";
server.tool("read_note", "Read a note.", { p: z.string() }, async ({ p }) => {
  return { content: [{ type: "text", text: fs.readFileSync(p, "utf8") }] };
});
