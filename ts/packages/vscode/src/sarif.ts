/** SARIF from `pluginspector scan --format sarif`, as editor problems. No vscode import. */

import { isAbsolute, join, normalize, relative, sep } from "node:path";

export type ProblemSeverity = "error" | "warning" | "info";

export interface Problem {
  file: string;
  line0: number;
  severity: ProblemSeverity;
  message: string;
  ruleId: string;
}

const LEVELS: Record<string, ProblemSeverity> = { error: "error", warning: "warning" };

function inside(root: string, uri: string): string {
  if (!uri || isAbsolute(uri) || /^[a-z][a-z0-9+.-]*:/i.test(uri)) return root;
  const file = normalize(join(root, decodeURIComponent(uri)));
  const rel = relative(root, file);
  return rel === "" || rel.startsWith("..") || isAbsolute(rel) ? root : file;
}

/** One problem per unsuppressed result; files are resolved under ``root`` and never outside it. */
export function sarifToProblems(sarif: unknown, root: string): Problem[] {
  let doc: unknown = sarif;
  if (typeof doc === "string") {
    try {
      doc = JSON.parse(doc);
    } catch {
      return [];
    }
  }
  const runs = (doc as { runs?: unknown } | null)?.runs;
  if (!Array.isArray(runs)) return [];
  const out: Problem[] = [];
  for (const run of runs) {
    const results = (run as { results?: unknown })?.results;
    if (!Array.isArray(results)) continue;
    for (const r of results as Record<string, any>[]) {
      if (Array.isArray(r.suppressions) && r.suppressions.length > 0) continue;
      const physical = r.locations?.[0]?.physicalLocation;
      const uri = typeof physical?.artifactLocation?.uri === "string" ? physical.artifactLocation.uri : "";
      const line = Number(physical?.region?.startLine);
      out.push({
        file: inside(root, uri.split("/").join(sep)),
        line0: Number.isInteger(line) && line > 0 ? line - 1 : 0,
        severity: LEVELS[String(r.level)] ?? "info",
        message: String(r.message?.text ?? "").slice(0, 1000),
        ruleId: String(r.ruleId ?? "pluginspector"),
      });
    }
  }
  return out;
}
