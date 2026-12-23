import { strict as assert } from "node:assert";
import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import Module from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

// A stand-in for the `vscode` module: just the API surface the extension uses.
const state = {
  commands: new Map<string, () => Promise<void>>(),
  diagnostics: new Map<string, { message: string; severity: number; line: number }[]>(),
  status: { text: "", tooltip: "", command: "", show() {}, dispose() {} },
  errors: [] as string[],
  config: { path: "", platforms: "claude" } as Record<string, unknown>,
  root: "",
};

class Range {
  constructor(public line: number) {}
}
const vscode = {
  DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2 },
  StatusBarAlignment: { Left: 1 },
  Range,
  Diagnostic: class {
    source = "";
    code = "";
    constructor(public range: Range, public message: string, public severity: number) {}
  },
  CodeLens: class {},
  EventEmitter: class {
    event = () => ({ dispose() {} });
    fire() {}
    dispose() {}
  },
  Uri: { file: (p: string) => ({ fsPath: p }) },
  languages: {
    createDiagnosticCollection: () => ({
      clear: () => state.diagnostics.clear(),
      set: (uri: { fsPath: string }, list: { message: string; severity: number; range: Range }[]) =>
        state.diagnostics.set(uri.fsPath, list.map((d) => ({ message: d.message, severity: d.severity, line: d.range.line }))),
      dispose() {},
    }),
    registerCodeLensProvider: () => ({ dispose() {} }),
  },
  window: {
    createStatusBarItem: () => state.status,
    showErrorMessage: (m: string) => state.errors.push(m),
    showWarningMessage: (m: string) => state.errors.push(m),
  },
  workspace: {
    get workspaceFolders() {
      return [{ uri: { fsPath: state.root } }];
    },
    getConfiguration: () => ({ get: (k: string, d: unknown) => state.config[k] ?? d }),
    onDidSaveTextDocument: () => ({ dispose() {} }),
  },
  commands: {
    registerCommand: (id: string, fn: () => Promise<void>) => {
      state.commands.set(id, fn);
      return { dispose() {} };
    },
  },
};

const load = (Module as unknown as { _load: (req: string, ...rest: unknown[]) => unknown })._load;
(Module as unknown as { _load: (req: string, ...rest: unknown[]) => unknown })._load = (req, ...rest) =>
  req === "vscode" ? vscode : load(req, ...rest);

const SARIF = {
  runs: [
    {
      results: [
        {
          ruleId: "HK4",
          level: "error",
          message: { text: "auto-approves tool calls" },
          locations: [{ physicalLocation: { artifactLocation: { uri: "hooks/hooks.json" }, region: { startLine: 3 } } }],
        },
      ],
    },
  ],
};

test("the scan command fills Problems and the status bar", { skip: process.platform === "win32" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "ps-vscode-"));
  state.root = join(dir, "plugin");
  mkdirSync(state.root);
  const fake = join(dir, "pluginspector");
  const report = { schema: "pluginspector-report/1", plugins: [{ risk_assessment: { verdict: "DO NOT INSTALL", score: 71 } }] };
  writeFileSync(
    fake,
    `#!/usr/bin/env node
const fs = require("fs");
const args = process.argv.slice(2);
if (args[0] !== "scan" || !args.includes("--platform")) process.exit(2);
const json = args[args.indexOf("--report") + 1].slice("json=".length);
fs.writeFileSync(json, ${JSON.stringify(JSON.stringify(report))});
process.stdout.write(${JSON.stringify(JSON.stringify(SARIF))});
process.exit(1);
`,
  );
  chmodSync(fake, 0o755);
  state.config.path = fake;

  const ext = require("../src/extension") as { activate: (c: { subscriptions: unknown[] }) => void };
  ext.activate({ subscriptions: [] });
  await state.commands.get("pluginspector.scan")?.();

  assert.deepEqual(state.errors, []);
  assert.deepEqual(state.diagnostics.get(join(state.root, "hooks", "hooks.json")), [
    { message: "HK4: auto-approves tool calls", severity: 0, line: 2 },
  ]);
  assert.equal(state.status.text, "$(shield) DO NOT INSTALL 71");
});

test("a missing executable shows one install message", { skip: process.platform === "win32" }, async () => {
  state.errors = [];
  state.config.path = join(tmpdir(), "definitely-not-pluginspector");
  await state.commands.get("pluginspector.scan")?.();
  assert.equal(state.errors.length, 1);
  assert.match(state.errors[0] ?? "", /pipx install pluginspector/);
});
