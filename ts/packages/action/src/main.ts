/**
 * PluginSpector GitHub Action: run `pluginspector scan`, write outputs and the job summary,
 * upload SARIF to code scanning and keep one comment on the pull request up to date.
 * The scan's exit code decides the step; upload and comment failures (for example a
 * read-only token on a fork PR) are warnings.
 *
 * The workspace is whatever is being scanned, so nothing in it may choose the scanner, the
 * accepted findings or the report that gets posted.
 */

import { spawn as nodeSpawn } from "node:child_process";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { commentBody } from "./comment.js";
import { makeApi, uploadSarif, upsertComment } from "./github.js";
import { buildArgs, type Inputs, installArgs, readInputs } from "./inputs.js";
import { postSaved } from "./saved.js";
import { fromBase, readPullRequest } from "./trust.js";

type Env = Record<string, string | undefined>;

export interface Deps {
  cwd: string;
  platform: NodeJS.Platform;
  log: (line: string) => void;
  /** An empty folder outside the workspace. */
  tempDir: () => string;
  spawn: (cmd: string, args: string[], cwd: string) => Promise<number>;
  fetchImpl: typeof fetch;
}

const VERDICTS = ["SAFE", "CAUTION", "DO NOT INSTALL"];

interface Summary {
  verdict: string;
  score: number;
}

function summarize(path: string): Summary | null {
  try {
    const report = JSON.parse(readFileSync(path, "utf8")) as {
      plugins?: { risk_assessment?: { score?: number; verdict?: string } }[];
    };
    let verdict = "SAFE";
    let score = 0;
    for (const p of report.plugins ?? []) {
      const v = p.risk_assessment?.verdict ?? "SAFE";
      if (VERDICTS.indexOf(v) > VERDICTS.indexOf(verdict)) verdict = v;
      score = Math.max(score, p.risk_assessment?.score ?? 0);
    }
    return { verdict, score };
  } catch {
    return null;
  }
}

function output(env: Env, values: Record<string, string>): void {
  if (!env.GITHUB_OUTPUT) return;
  appendFileSync(env.GITHUB_OUTPUT, Object.entries(values).map(([k, v]) => `${k}=${v}\n`).join(""));
}

function warn(deps: Deps, what: string, err: unknown): void {
  deps.log(`::warning::PluginSpector could not ${what}: ${err instanceof Error ? err.message : String(err)}`);
}

/**
 * The program to run and its leading arguments. The launcher is installed in an empty folder:
 * `npx` in the workspace would obey the .npmrc and node_modules of whatever is being scanned.
 */
async function scanner(inputs: Inputs, deps: Deps): Promise<[string, string[]]> {
  if (inputs.binary) {
    // A relative binary path is relative to the workspace, like every other input path.
    return [/[\\/]/.test(inputs.binary) ? resolve(deps.cwd, inputs.binary) : inputs.binary, []];
  }
  if (deps.platform === "win32") {
    // npm is a .cmd script on Windows, which Node only starts through a shell.
    throw new Error("on Windows runners set the binary input to a pluginspector executable");
  }
  const dir = deps.tempDir();
  writeFileSync(join(dir, "package.json"), "{}\n"); // or npm looks for a project in the folders above
  const code = await deps.spawn("npm", installArgs(inputs.version), dir);
  if (code !== 0) throw new Error(`could not install pluginspector@${inputs.version} from npm (exit ${code})`);
  const root = join(dir, "node_modules", "pluginspector");
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { bin?: string | Record<string, string> };
  const bin = typeof pkg.bin === "string" ? pkg.bin : pkg.bin?.pluginspector;
  if (!bin) throw new Error(`pluginspector@${inputs.version} has no command`);
  return [process.execPath, [join(root, bin)]];
}

export async function run(env: Env, deps: Deps, actionVersion = "1.2.0"): Promise<number> {
  const fail = (err: unknown): number => {
    deps.log(`::error::${err instanceof Error ? err.message : String(err)}`);
    return 2;
  };
  let inputs: Inputs;
  try {
    inputs = readInputs(env, actionVersion);
  } catch (err) {
    return fail(err);
  }
  const repo = env.GITHUB_REPOSITORY ?? "";
  const api = makeApi(inputs.token, deps.fetchImpl, env.GITHUB_API_URL || "https://api.github.com");

  if (inputs.commentFrom) {
    try {
      deps.log(`PluginSpector: ${await postSaved(env, api, repo, resolve(deps.cwd, inputs.commentFrom))}`);
      return 0;
    } catch (err) {
      return fail(err);
    }
  }

  const files = {
    sarif: resolve(deps.cwd, inputs.sarif),
    json: resolve(deps.cwd, "pluginspector.json"),
    markdown: resolve(deps.cwd, "pluginspector.md"),
  };
  // Reports that came with the checkout would be posted as ours if the scan failed.
  for (const f of Object.values(files)) rmSync(f, { force: true });

  const pr = readPullRequest(env);
  let program: string;
  let lead: string[];
  try {
    if (pr?.fromFork) {
      for (const name of ["baseline", "previous"] as const) {
        const asked = inputs[name];
        inputs[name] = await fromBase(api, repo, pr.baseRef, deps.cwd, asked, deps.tempDir());
        if (asked && !inputs[name]) {
          deps.log(`::warning::PluginSpector ignored ${name}: ${asked} is only in this pull request, not on ${pr.baseRef}`);
        }
      }
    }
    [program, lead] = await scanner(inputs, deps);
  } catch (err) {
    return fail(err);
  }
  const code = await deps.spawn(program, [...lead, ...buildArgs(inputs, files)], deps.cwd);
  const summary = summarize(files.json);
  output(env, {
    "exit-code": String(code),
    sarif: files.sarif,
    report: files.json,
    ...(summary ? { verdict: summary.verdict, score: String(summary.score) } : {}),
  });
  const markdown = existsSync(files.markdown) ? readFileSync(files.markdown, "utf8") : "";
  if (markdown && env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, markdown);

  if (summary && inputs.token && repo) {
    if (inputs.uploadSarif && env.GITHUB_SHA && env.GITHUB_REF && existsSync(files.sarif)) {
      try {
        await uploadSarif(api, repo, readFileSync(files.sarif, "utf8"), env.GITHUB_SHA, env.GITHUB_REF);
      } catch (err) {
        warn(deps, "upload SARIF (needs permissions: security-events: write)", err);
      }
    }
    if (inputs.comment && pr && pr.number !== null && markdown) {
      try {
        await upsertComment(api, repo, pr.number, commentBody(markdown));
      } catch (err) {
        warn(deps, "comment on the pull request (needs permissions: pull-requests: write; for forks, a comment-from workflow)", err);
      }
    }
  }

  if (code === 0) return 0;
  deps.log(
    code === 1
      ? `::error::PluginSpector gate failed: ${summary ? `${summary.verdict}, score ${summary.score}` : "see the report"}`
      : `::error::PluginSpector could not complete the scan (exit ${code})`,
  );
  return code;
}

function actionVersion(): string {
  const pkg = join(dirname(fileURLToPath(import.meta.url)), "..", "package.json");
  return (JSON.parse(readFileSync(pkg, "utf8")) as { version: string }).version;
}

function invokedDirectly(): boolean {
  const script = process.argv[1];
  if (script === undefined) return false;
  try {
    return realpathSync(script) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (invokedDirectly()) {
  const deps: Deps = {
    cwd: process.env.GITHUB_WORKSPACE ?? process.cwd(),
    platform: process.platform,
    log: (line) => process.stdout.write(`${line}\n`),
    tempDir: () => mkdtempSync(join(process.env.RUNNER_TEMP ?? tmpdir(), "pluginspector-")),
    spawn: (cmd, args, cwd) =>
      new Promise((done) => {
        // The workflow decides, not the defaults of whoever set up a self-hosted runner.
        const env = { ...process.env, PLUGINSPECTOR_NO_SETTINGS: "1" };
        const child = nodeSpawn(cmd, args, { stdio: "inherit", cwd, env });
        child.on("error", (err) => {
          process.stdout.write(`::error::could not start ${cmd}: ${err.message}\n`);
          done(127);
        });
        child.on("close", (status) => done(status ?? 2));
      }),
    fetchImpl: fetch,
  };
  run(process.env, deps, actionVersion()).then(
    (code) => process.exit(code),
    (err: unknown) => {
      process.stdout.write(`::error::${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(2);
    },
  );
}
