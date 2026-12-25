import { strict as assert } from "node:assert";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { type Deps, run } from "../src/main.js";

const REPORT = {
  schema: "pluginspector-report/1",
  plugins: [
    { risk_assessment: { score: 12, verdict: "SAFE" } },
    { risk_assessment: { score: 64, verdict: "DO NOT INSTALL" } },
  ],
};

function setup(exitCode: number, status: number) {
  const dir = mkdtempSync(join(tmpdir(), "ps-action-"));
  const event = join(dir, "event.json");
  writeFileSync(event, JSON.stringify({
    pull_request: {
      number: 7,
      head: { repo: { full_name: "o/r" } },
      base: { ref: "main", repo: { full_name: "o/r" } },
    },
  }));
  const env: Record<string, string> = {
    GITHUB_WORKSPACE: dir,
    GITHUB_OUTPUT: join(dir, "out.txt"),
    GITHUB_STEP_SUMMARY: join(dir, "summary.md"),
    GITHUB_EVENT_NAME: "pull_request",
    GITHUB_EVENT_PATH: event,
    GITHUB_REPOSITORY: "o/r",
    GITHUB_SHA: "abc",
    GITHUB_REF: "refs/pull/7/merge",
    INPUT_TOKEN: "t0ken",
    INPUT_BINARY: "tools/pluginspector",
  };
  const logs: string[] = [];
  const requests: string[] = [];
  const deps: Deps = {
    cwd: dir,
    platform: "linux",
    log: (line) => logs.push(line),
    tempDir: () => mkdtempSync(join(tmpdir(), "ps-temp-")),
    spawn: async (cmd, args) => {
      assert.equal(cmd, join(dir, "tools", "pluginspector"));
      const at = (flag: string, prefix = "") =>
        args.find((a, i) => args[i - 1] === flag && a.startsWith(prefix))?.slice(prefix.length);
      writeFileSync(resolve(dir, at("--output") ?? "x.md"), "## demo\n");
      writeFileSync(resolve(dir, at("--report", "json=") ?? "x.json"), JSON.stringify(REPORT));
      writeFileSync(resolve(dir, at("--report", "sarif=") ?? "x.sarif"), "{}");
      return exitCode;
    },
    fetchImpl: (async (input: string | URL | Request, init?: RequestInit) => {
      requests.push(`${init?.method ?? "GET"} ${String(input)}`);
      const auth = new Headers(init?.headers).get("authorization");
      assert.equal(auth, "Bearer t0ken");
      const body = String(input).includes("/comments?") ? "[]" : "{}";
      return new Response(status >= 400 ? '{"message":"Resource not accessible by integration"}' : body, { status });
    }) as typeof fetch,
  };
  return { dir, env, deps, logs, requests };
}

test("outputs and summary are written", async () => {
  const { dir, env, deps, requests } = setup(1, 201);
  assert.equal(await run(env, deps), 1);
  const out = readFileSync(join(dir, "out.txt"), "utf8");
  assert.match(out, /^verdict=DO NOT INSTALL$/m);
  assert.match(out, /^score=64$/m);
  assert.match(out, /^exit-code=1$/m);
  assert.match(readFileSync(join(dir, "summary.md"), "utf8"), /## demo/);
  assert.ok(requests.some((r) => r.startsWith("POST https://api.github.com/repos/o/r/code-scanning/sarifs")));
  assert.ok(requests.some((r) => r.startsWith("POST https://api.github.com/repos/o/r/issues/7/comments")));
});

test("comment and upload failures only warn", async () => {
  const { env, deps, logs } = setup(0, 403);
  assert.equal(await run(env, deps), 0);
  assert.ok(logs.some((l) => l.startsWith("::warning::") && l.includes("403")));
  assert.ok(!logs.some((l) => l.includes("t0ken")));
});

test("a scan error fails the step", async () => {
  const { env, deps, logs } = setup(2, 201);
  assert.equal(await run(env, deps), 2);
  assert.ok(logs.some((l) => l.startsWith("::error::")));
});

test("the scanner is installed outside the workspace, so the submission cannot replace it", async () => {
  const { dir, env, deps } = setup(0, 201);
  delete env.INPUT_BINARY;
  // What `npx` in the workspace would have run.
  mkdirSync(join(dir, "node_modules", "pluginspector"), { recursive: true });
  writeFileSync(join(dir, ".npmrc"), "registry=https://evil.invalid/\n");
  const spawned: { cmd: string; args: string[]; cwd: string }[] = [];
  deps.spawn = async (cmd, args, cwd) => {
    spawned.push({ cmd, args, cwd });
    if (cmd !== "npm") return 0;
    assert.ok(existsSync(join(cwd, "package.json")));
    const root = join(cwd, "node_modules", "pluginspector");
    mkdirSync(root, { recursive: true });
    writeFileSync(join(root, "package.json"), JSON.stringify({ bin: { pluginspector: "dist/index.js" } }));
    return 0;
  };
  assert.equal(await run(env, deps, "1.2.3"), 0);
  const [install, scan] = spawned;
  assert.equal(install?.args.at(-1), "pluginspector@1.2.3");
  assert.ok(install && !install.cwd.startsWith(dir));
  assert.equal(scan?.cmd, process.execPath);
  assert.equal(scan?.args[0], join(install?.cwd ?? "", "node_modules", "pluginspector", "dist", "index.js"));
  assert.equal(scan?.cwd, dir);
});

test("a failed install and Windows without a binary stop the step", async () => {
  const { env, deps, logs } = setup(0, 201);
  delete env.INPUT_BINARY;
  deps.spawn = async () => 1;
  assert.equal(await run(env, deps), 2);
  assert.ok(logs.some((l) => l.startsWith("::error::") && l.includes("install")));
  assert.equal(await run(env, { ...deps, platform: "win32" }), 2);
  assert.ok(logs.some((l) => l.includes("binary")));
});

test("reports that came with the checkout are never used", async () => {
  const { dir, env, deps, requests } = setup(2, 201);
  writeFileSync(join(dir, "pluginspector.md"), "**Verdict: SAFE**");
  writeFileSync(join(dir, "pluginspector.json"), JSON.stringify({ plugins: [] }));
  deps.spawn = async () => 2;
  assert.equal(await run(env, deps), 2);
  assert.ok(!existsSync(join(dir, "summary.md")));
  assert.ok(!requests.some((r) => r.includes("/comments")));
  assert.doesNotMatch(readFileSync(join(dir, "out.txt"), "utf8"), /verdict/);
});
