import { strict as assert } from "node:assert";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import type { Api } from "../src/github.js";
import { postSaved } from "../src/saved.js";

const SHA = "a".repeat(40);
const FORK = "submitter/r";

interface Setup {
  event?: string;
  trigger?: string;
  /** The commit GitHub names as the pull request's head: when listed, and when asked again. */
  heads?: [string, string];
  files?: { filename: string; previous_filename?: string }[];
  report?: string | null;
}

async function post(s: Setup) {
  const dir = mkdtempSync(join(tmpdir(), "ps-saved-"));
  const event = join(dir, "event.json");
  writeFileSync(event, JSON.stringify({
    workflow_run: {
      event: s.trigger ?? "pull_request", head_sha: SHA, head_branch: "new#1", html_url: "https://github.com/o/r/actions/runs/1",
      head_repository: { full_name: FORK, owner: { login: "submitter" } },
    },
  }));
  const report = join(dir, "pluginspector.md");
  if (s.report !== null) writeFileSync(report, s.report ?? "**Verdict: SAFE**\n");
  const [listed, again] = s.heads ?? [SHA, SHA];
  const all = s.files ?? [{ filename: "plugins/x/plugin.json" }];
  const calls: { method: string; path: string; body?: unknown }[] = [];
  const pull = (sha: string) => ({ number: 7, head: { sha, repo: { full_name: FORK } } });
  const api: Api = {
    async request(method, path, body) {
      calls.push({ method, path, body });
      const p = path.replace("/repos/o/r", "");
      if (p === "/pulls?state=open&head=submitter%3Anew%231&per_page=100") return { status: 200, json: [pull(listed)] };
      if (p.startsWith("/pulls/7/files")) {
        const page = Number(/&page=(\d+)/.exec(p)?.[1]);
        return { status: 200, json: all.slice((page - 1) * 100, page * 100) };
      }
      if (p === "/pulls/7") return { status: 200, json: pull(again) };
      if (method === "POST" && p === "/issues/7/comments") return { status: 201, json: {} };
      return { status: 200, json: [] };
    },
  };
  const log = await postSaved({ GITHUB_EVENT_NAME: s.event ?? "workflow_run", GITHUB_EVENT_PATH: event }, api, "o/r", report);
  const posted = (calls.find((c) => c.method === "POST")?.body as { body: string } | undefined)?.body;
  return { log, posted };
}

test("the saved report is posted on the fork's pull request", async () => {
  const { log, posted } = await post({});
  assert.match(log, /created the comment on #7/);
  assert.match(posted ?? "", /Verdict: SAFE/);
});

test("a pull request that edits the workflows cannot have its own report posted", async () => {
  for (const file of [
    { filename: ".github/workflows/pluginspector-intake.yml" },
    { filename: "old.yml", previous_filename: ".github/workflows/pluginspector-intake.yml" },
  ]) {
    const { posted } = await post({ files: [{ filename: "a" }, file] });
    assert.match(posted ?? "", /Not verified/);
    assert.doesNotMatch(posted ?? "", /Verdict: SAFE/);
  }
});

test("a workflow change on a later page of files is seen, and too many files are not trusted", async () => {
  const many = (n: number) => Array.from({ length: n }, (_, i) => ({ filename: `plugins/${i}` }));
  assert.match((await post({ files: [...many(250), { filename: ".github/x" }] })).posted ?? "", /Not verified/);
  assert.match((await post({ files: many(250) })).posted ?? "", /Verdict: SAFE/);
  assert.match((await post({ files: many(3000) })).posted ?? "", /Not verified/);
});

test("nothing is posted for a commit that is no longer the newest", async () => {
  const newer = "b".repeat(40);
  assert.equal((await post({ heads: [newer, newer] })).posted, undefined);
  // Pushed while we were looking: the file list was not of the scanned commit.
  assert.equal((await post({ heads: [SHA, newer] })).posted, undefined);
});

test("a scan that left no report says so", async () => {
  assert.match((await post({ report: null })).posted ?? "", /did not finish/);
});

test("other triggers", async () => {
  assert.equal((await post({ trigger: "push" })).posted, undefined);
  await assert.rejects(post({ event: "pull_request" }), /workflow_run/);
});
