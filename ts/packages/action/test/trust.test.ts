import { strict as assert } from "node:assert";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { type Deps, run } from "../src/main.js";

const BASELINE = ".pluginspector-baseline.yaml";
const REVIEWED = "version: 1\nentries: []\n";

interface Setup {
  head?: string | null;
  baseline?: string;
  /** What GitHub answers for the contents of a path on the base branch. */
  base?: Record<string, { status: number; json: unknown }>;
}

async function scan({ head = "submitter/r", baseline = BASELINE, base = {} }: Setup) {
  const dir = mkdtempSync(join(tmpdir(), "ps-trust-"));
  const event = join(dir, "event.json");
  writeFileSync(event, JSON.stringify({
    pull_request: {
      number: 7,
      head: { repo: head === null ? null : { full_name: head } },
      base: { ref: "main", repo: { full_name: "o/r" } },
    },
  }));
  writeFileSync(join(dir, BASELINE), "entries: [accept my own findings]\n");
  const logs: string[] = [];
  const asked: string[] = [];
  let args: string[] | null = null;
  const deps: Deps = {
    cwd: dir,
    platform: "linux",
    log: (line) => logs.push(line),
    tempDir: () => mkdtempSync(join(tmpdir(), "ps-temp-")),
    spawn: async (_cmd, a) => {
      args = a;
      return 0;
    },
    fetchImpl: (async (input: string | URL | Request) => {
      const path = String(input).replace("https://api.github.com/repos/o/r", "");
      asked.push(path);
      const { status, json } = base[path] ?? { status: 404, json: { message: "Not Found" } };
      return new Response(JSON.stringify(json), { status });
    }) as typeof fetch,
  };
  const env = {
    GITHUB_EVENT_NAME: "pull_request",
    GITHUB_EVENT_PATH: event,
    GITHUB_REPOSITORY: "o/r",
    INPUT_TOKEN: "t",
    INPUT_BINARY: "/opt/pluginspector",
    INPUT_BASELINE: baseline,
  };
  const code = await run(env, deps);
  const at = (flag: string) => (args as string[] | null)?.[(args as string[] | null)?.indexOf(flag) as number + 1];
  const used = (args as string[] | null)?.includes("--baseline") ? at("--baseline") : undefined;
  return { code, dir, logs, asked, used, scanned: args !== null };
}

const onBase = {
  [`/contents/${BASELINE}?ref=main`]: { status: 200, json: { type: "file", sha: "b10b" } },
  "/git/blobs/b10b": { status: 200, json: { content: Buffer.from(REVIEWED).toString("base64") } },
};

test("a fork's own baseline is replaced by the base branch's", async () => {
  const { used, dir } = await scan({ base: onBase });
  assert.ok(used && !used.startsWith(dir));
  assert.equal(readFileSync(used, "utf8"), REVIEWED);
});

test("a baseline that only the fork has is ignored, and the log says so", async () => {
  const { used, logs, scanned } = await scan({});
  assert.ok(scanned);
  assert.equal(used, undefined);
  assert.ok(logs.some((l) => l.startsWith("::warning::") && l.includes("ignored baseline")));
});

test("a deleted fork is not trusted either", async () => {
  const { used } = await scan({ head: null });
  assert.equal(used, undefined);
});

test("a branch of the repository itself may bring its baseline", async () => {
  const { used, asked } = await scan({ head: "O/R" });
  assert.equal(used, BASELINE);
  assert.deepEqual(asked, []);
});

test("when the base branch cannot be read, nothing is scanned with the fork's file", async () => {
  for (const status of [401, 403, 500]) {
    const { code, scanned } = await scan({ base: { [`/contents/${BASELINE}?ref=main`]: { status, json: {} } } });
    assert.equal(code, 2);
    assert.ok(!scanned);
  }
});

test("a folder or a link on the base branch is refused", async () => {
  for (const type of ["dir", "symlink", "submodule"]) {
    const { code } = await scan({ base: { [`/contents/${BASELINE}?ref=main`]: { status: 200, json: { type, sha: "x" } } } });
    assert.equal(code, 2);
  }
});

test("a detour through other folders is still the same file", async () => {
  const { used, dir } = await scan({ baseline: `./x/../${BASELINE}`, base: onBase });
  assert.ok(used && !used.startsWith(dir));
});

test("files from outside the workspace are the workflow's own", async () => {
  const { used, asked } = await scan({ baseline: "/opt/reviewed/baseline.yaml" });
  assert.equal(used, "/opt/reviewed/baseline.yaml");
  assert.deepEqual(asked, []);
});
