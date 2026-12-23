import { strict as assert } from "node:assert";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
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
  writeFileSync(event, JSON.stringify({ pull_request: { number: 7 } }));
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
