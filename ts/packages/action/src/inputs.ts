/** Action inputs, read from the INPUT_* environment variables GitHub sets. */

export interface Inputs {
  target: string;
  platform: string;
  failOn: string;
  failOnIncomplete: boolean;
  baseline: string;
  previous: string;
  args: string[];
  version: string;
  binary: string;
  sarif: string;
  uploadSarif: boolean;
  comment: boolean;
  token: string;
}

export interface Files {
  sarif: string;
  json: string;
  markdown: string;
}

const SEVERITIES = ["low", "medium", "high", "critical", "none", ""];
const VERSION = /^\d+\.\d+\.\d+([.-][0-9A-Za-z.-]+)?$/;

type Env = Record<string, string | undefined>;

function get(env: Env, name: string, fallback = ""): string {
  const v = env[`INPUT_${name.replace(/ /g, "_").toUpperCase()}`];
  return v === undefined || v.trim() === "" ? fallback : v.trim();
}

function bool(env: Env, name: string, fallback: boolean): boolean {
  const v = get(env, name, String(fallback)).toLowerCase();
  if (v === "true") return true;
  if (v === "false") return false;
  throw new Error(`input ${name} must be true or false, got ${JSON.stringify(v)}`);
}

export function readInputs(env: Env, actionVersion: string): Inputs {
  const failOn = get(env, "fail-on", "high").toLowerCase();
  if (!SEVERITIES.includes(failOn)) {
    throw new Error(`input fail-on must be low, medium, high, critical or none, got ${JSON.stringify(failOn)}`);
  }
  const version = get(env, "version", actionVersion);
  if (!VERSION.test(version)) {
    throw new Error(`input version must be an exact version such as 0.3.0, got ${JSON.stringify(version)}`);
  }
  return {
    target: get(env, "target", "."),
    platform: get(env, "platform"),
    failOn: failOn === "none" ? "" : failOn,
    failOnIncomplete: bool(env, "fail-on-incomplete", false),
    baseline: get(env, "baseline"),
    previous: get(env, "previous"),
    args: get(env, "args").split(/\s+/).filter(Boolean),
    version,
    binary: get(env, "binary"),
    sarif: get(env, "sarif", "pluginspector.sarif"),
    uploadSarif: bool(env, "upload-sarif", true),
    comment: bool(env, "comment", true),
    token: get(env, "token"),
  };
}

/** The `pluginspector` arguments for these inputs: always an argv array, never a shell line. */
export function buildArgs(i: Inputs, files: Files): string[] {
  const args = [
    "scan", i.target,
    "--format", "markdown", "--output", files.markdown,
    "--report", `sarif=${files.sarif}`, "--report", `json=${files.json}`,
  ];
  if (i.platform) args.push("--platform", i.platform);
  if (i.failOn) args.push("--fail-on", i.failOn);
  if (i.failOnIncomplete) args.push("--fail-on-incomplete");
  if (i.baseline) args.push("--baseline", i.baseline);
  if (i.previous) args.push("--previous", i.previous);
  return [...args, ...i.args];
}

/** The program to run and its leading arguments. */
export function command(i: Inputs, platform: NodeJS.Platform): [string, string[]] {
  if (i.binary) return [i.binary, []];
  if (platform === "win32") {
    // npx is a .cmd script on Windows, which Node only starts through a shell.
    throw new Error("on Windows runners set the binary input to a pluginspector executable");
  }
  return ["npx", ["--yes", `pluginspector@${i.version}`]];
}
