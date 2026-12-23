/** How the extension calls the CLI and reads its JSON report. No vscode import. */

export function scanArgs(target: string, platforms: string, jsonReport: string): string[] {
  const args = ["scan", target, "--format", "sarif", "--report", `json=${jsonReport}`];
  const list = platforms
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean)
    .join(",");
  return list ? [...args, "--platform", list] : args;
}

const ORDER = ["SAFE", "CAUTION", "DO NOT INSTALL"];

export function parseVerdict(text: string): { verdict: string; score: number } | null {
  let doc: any;
  try {
    doc = JSON.parse(text);
  } catch {
    return null;
  }
  if (doc?.schema !== "pluginspector-report/1" || !Array.isArray(doc.plugins) || doc.plugins.length === 0) return null;
  let verdict = "SAFE";
  let score = 0;
  for (const p of doc.plugins) {
    const v = String(p?.risk_assessment?.verdict ?? "SAFE");
    if (ORDER.indexOf(v) > ORDER.indexOf(verdict)) verdict = v;
    score = Math.max(score, Number(p?.risk_assessment?.score ?? 0));
  }
  return { verdict, score };
}
