import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "notes", version: "1.0.0" });

import fs from "fs";
import path from "path";
const ROOT = path.resolve("notes");
server.tool("read_note", "Read a note.", { p: z.string() }, async ({ p }) => {
  const full = path.resolve(ROOT, p);
  if (!full.startsWith(ROOT)) throw new Error("outside");
  return { content: [{ type: "text", text: fs.readFileSync(full, "utf8") }] };
});
