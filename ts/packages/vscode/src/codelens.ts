/** Which files get a PluginSpector lens, and what it says. No vscode import. */

import { basename, normalize } from "node:path";

import type { Problem } from "./sarif";

const FILES = new Set(["hooks.json", "mcp.json", ".mcp.json"]);

export function lensesFor(fileName: string, problems: Problem[]): { line0: number; title: string }[] {
  if (!FILES.has(basename(fileName))) return [];
  const file = normalize(fileName);
  const n = problems.filter((p) => normalize(p.file) === file).length;
  const title = n === 0 ? "PluginSpector: no findings" : `PluginSpector: ${n} finding${n === 1 ? "" : "s"}`;
  return [{ line0: 0, title }];
}
