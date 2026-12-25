/**
 * PluginSpector for VS Code: runs the local `pluginspector` CLI on the workspace folder (never
 * the network: the CLI works offline), shows its findings in the Problems panel, a lens on
 * hooks and MCP files, and the verdict in the status bar.
 */

import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import * as vscode from "vscode";

import { lensesFor } from "./codelens";
import { parseVerdict, scanArgs } from "./run";
import { type Problem, sarifToProblems } from "./sarif";

const SEVERITY: Record<Problem["severity"], vscode.DiagnosticSeverity> = {
  error: vscode.DiagnosticSeverity.Error,
  warning: vscode.DiagnosticSeverity.Warning,
  info: vscode.DiagnosticSeverity.Information,
};
const WATCHED = /(^|[\\/])(hooks\.json|\.?mcp\.json|plugin\.json|gemini-extension\.json|SKILL\.md)$/;

let problems: Problem[] = [];

function run(bin: string, args: string[], cwd: string): Promise<{ code: number; stdout: string; stderr: string; missing: boolean }> {
  return new Promise((done) => {
    // The extension has its own settings; the defaults of `pluginspector setup` are for the terminal.
    const env = { ...process.env, PLUGINSPECTOR_NO_SETTINGS: "1" };
    execFile(bin, args, { cwd, env, maxBuffer: 64 * 1024 * 1024, windowsHide: true }, (err, stdout, stderr) => {
      const e = err as (NodeJS.ErrnoException & { code?: number | string }) | null;
      done({
        code: e ? (typeof e.code === "number" ? e.code : 2) : 0,
        stdout: String(stdout),
        stderr: String(stderr),
        missing: e?.code === "ENOENT",
      });
    });
  });
}

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection("pluginspector");
  const status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 50);
  status.command = "pluginspector.scan";
  const lensChanged = new vscode.EventEmitter<void>();
  context.subscriptions.push(diagnostics, status, lensChanged);

  async function scan(): Promise<void> {
    const folder = vscode.workspace.workspaceFolders?.[0];
    if (!folder) {
      void vscode.window.showWarningMessage("PluginSpector: open the plugin's folder first.");
      return;
    }
    const config = vscode.workspace.getConfiguration("pluginspector");
    const bin = config.get<string>("path", "pluginspector") || "pluginspector";
    const root = folder.uri.fsPath;
    const tmp = mkdtempSync(join(tmpdir(), "pluginspector-"));
    const jsonReport = join(tmp, "report.json");
    status.text = "$(sync~spin) PluginSpector";
    status.show();
    try {
      const r = await run(bin, scanArgs(root, config.get<string>("platforms", ""), jsonReport), root);
      if (r.missing) {
        status.text = "$(shield) PluginSpector: not installed";
        void vscode.window.showErrorMessage(
          `PluginSpector: "${bin}" was not found. Install it with \`pipx install pluginspector\` ` +
            "(or download the standalone binary) and set pluginspector.path if it is not on PATH.",
        );
        return;
      }
      if (r.code === 2) {
        status.text = "$(shield) PluginSpector: scan failed";
        void vscode.window.showErrorMessage(`PluginSpector could not scan: ${r.stderr.trim().slice(0, 500)}`);
        return;
      }
      problems = sarifToProblems(r.stdout, root);
      const byFile = new Map<string, vscode.Diagnostic[]>();
      for (const p of problems) {
        const range = new vscode.Range(p.line0, 0, p.line0, Number.MAX_SAFE_INTEGER);
        const d = new vscode.Diagnostic(range, `${p.ruleId}: ${p.message}`, SEVERITY[p.severity]);
        d.source = "PluginSpector";
        d.code = p.ruleId;
        byFile.set(p.file, [...(byFile.get(p.file) ?? []), d]);
      }
      diagnostics.clear();
      for (const [file, list] of byFile) diagnostics.set(vscode.Uri.file(file), list);
      let verdict: ReturnType<typeof parseVerdict> = null;
      try {
        verdict = parseVerdict(readFileSync(jsonReport, "utf8"));
      } catch {
        verdict = null;
      }
      status.text = verdict ? `$(shield) ${verdict.verdict} ${verdict.score}` : "$(shield) PluginSpector";
      status.tooltip = "PluginSpector: click to scan again";
      lensChanged.fire();
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  context.subscriptions.push(
    vscode.commands.registerCommand("pluginspector.scan", scan),
    vscode.languages.registerCodeLensProvider(
      [{ pattern: "**/hooks.json" }, { pattern: "**/mcp.json" }, { pattern: "**/.mcp.json" }],
      {
        onDidChangeCodeLenses: lensChanged.event,
        provideCodeLenses(doc) {
          return lensesFor(doc.uri.fsPath, problems).map(
            (l) => new vscode.CodeLens(new vscode.Range(l.line0, 0, l.line0, 0), { title: l.title, command: "pluginspector.scan" }),
          );
        },
      },
    ),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (vscode.workspace.getConfiguration("pluginspector").get<boolean>("scanOnSave", false) && WATCHED.test(doc.uri.fsPath)) {
        void scan();
      }
    }),
  );
}

export function deactivate(): void {}
