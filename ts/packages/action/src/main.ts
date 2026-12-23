/**
 * PluginSpector GitHub Action: run `pluginspector scan`, write outputs and the job summary,
 * upload SARIF to code scanning and keep one comment on the pull request up to date.
 * The scan's exit code decides the step; upload and comment failures (for example a
 * read-only token on a fork PR) are warnings.
 */

import { spawn as nodeSpawn } from "node:child_process";
import { appendFileSync, existsSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { commentBody } from "./comment.js";
import { makeApi, uploadSarif, upsertComment } from "./github.js";
import { buildArgs, command, readInputs } from "./inputs.js";

type Env = Record<string, string | undefined>;

export interface Deps {
  cwd: string;
  platform: NodeJS.Platform;
  log: (line: string) => void;
  spawn: (cmd: string, args: string[]) => Promise<number>;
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

function prNumber(env: Env): number | null {
  if (!env.GITHUB_EVENT_PATH || !env.GITHUB_EVENT_NAME?.startsWith("pull_request")) return null;
  try {
    const event = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf8")) as { pull_request?: { number?: number } };
    return event.pull_request?.number ?? null;
  } catch {
    return null;
  }
}

function warn(deps: Deps, what: string, err: unknown): void {
  deps.log(`::warning::PluginSpector could not ${what}: ${err instanceof Error ? err.message : String(err)}`);
}

export async function run(env: Env, deps: Deps, actionVersion = "1.0.0"): Promise<number> {
  let inputs;
  try {
    inputs = readInputs(env, actionVersion);
  } catch (err) {
    deps.log(`::error::${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }
  const files = {
    sarif: resolve(deps.cwd, inputs.sarif),
    json: resolve(deps.cwd, "pluginspector.json"),
    markdown: resolve(deps.cwd, "pluginspector.md"),
  };
  let program: string;
  let lead: string[];
  try {
    [program, lead] = command(inputs, deps.platform);
  } catch (err) {
    deps.log(`::error::${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }
  // A relative binary path is relative to the workspace, like every other input path.
  if (inputs.binary && /[\\/]/.test(program)) program = resolve(deps.cwd, program);
  const code = await deps.spawn(program, [...lead, ...buildArgs(inputs, files)]);
  const summary = summarize(files.json);
  output(env, {
    "exit-code": String(code),
    sarif: files.sarif,
    report: files.json,
    ...(summary ? { verdict: summary.verdict, score: String(summary.score) } : {}),
  });
  const markdown = existsSync(files.markdown) ? readFileSync(files.markdown, "utf8") : "";
  if (markdown && env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, markdown);

  if (summary && inputs.token && env.GITHUB_REPOSITORY) {
    const api = makeApi(inputs.token, deps.fetchImpl, env.GITHUB_API_URL || "https://api.github.com");
    if (inputs.uploadSarif && env.GITHUB_SHA && env.GITHUB_REF && existsSync(files.sarif)) {
      try {
        await uploadSarif(api, env.GITHUB_REPOSITORY, readFileSync(files.sarif, "utf8"), env.GITHUB_SHA, env.GITHUB_REF);
      } catch (err) {
        warn(deps, "upload SARIF (needs permissions: security-events: write)", err);
      }
    }
    const pr = prNumber(env);
    if (inputs.comment && pr !== null && markdown) {
      try {
        await upsertComment(api, env.GITHUB_REPOSITORY, pr, commentBody(markdown));
      } catch (err) {
        warn(deps, "comment on the pull request (needs permissions: pull-requests: write)", err);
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
    spawn: (cmd, args) =>
      new Promise((done) => {
        const child = nodeSpawn(cmd, args, { stdio: "inherit", cwd: process.env.GITHUB_WORKSPACE ?? process.cwd() });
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
