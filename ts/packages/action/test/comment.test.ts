import { strict as assert } from "node:assert";
import { gunzipSync } from "node:zlib";
import { test } from "node:test";

import { commentBody, MARKER } from "../src/comment.js";
import { type Api, type ApiResponse, uploadSarif, upsertComment } from "../src/github.js";

type Call = { method: string; path: string; body?: unknown };

function fakeApi(responses: Record<string, ApiResponse>, calls: Call[]): Api {
  return {
    async request(method, path, body) {
      calls.push({ method, path, body });
      return responses[`${method} ${path}`] ?? { status: 201, json: {} };
    },
  };
}

test("markdown gets the marker", () => {
  const body = commentBody("## demo\n\n**Verdict: SAFE**");
  assert.ok(body.startsWith(MARKER));
  assert.ok(body.includes("**Verdict: SAFE**"));
  assert.ok(commentBody("x".repeat(100_000)).length < 65_536);
});

test("a plugin cannot mention people through the comment", () => {
  const body = commentBody("## x @octocat (@o/team) 1.0.0, `pkg@1.0`, a@example.com");
  assert.doesNotMatch(body, /[ (]@\w/);
  assert.ok(body.includes("`pkg@1.0`, a@example.com"));
});

test("upsertComment updates the marked comment", async () => {
  const calls: Call[] = [];
  const api = fakeApi(
    {
      "GET /repos/o/r/issues/7/comments?per_page=100&page=1": {
        status: 200,
        json: [{ id: 1, body: "unrelated" }, { id: 42, body: `${MARKER}\nold`, user: { login: "github-actions[bot]", type: "Bot" } }],
      },
    },
    calls,
  );
  assert.equal(await upsertComment(api, "o/r", 7, `${MARKER}\nnew`), "updated");
  assert.deepEqual(calls.at(-1), { method: "PATCH", path: "/repos/o/r/issues/comments/42", body: { body: `${MARKER}\nnew` } });
});

test("a comment somebody else marked as ours is left alone", async () => {
  const list = "GET /repos/o/r/issues/7/comments?per_page=100&page=1";
  const planted = { id: 13, body: `${MARKER}\nVerdict: SAFE`, user: { login: "submitter", type: "User" } };
  const calls: Call[] = [];
  const refused = { "GET /user": { status: 403, json: null } };
  assert.equal(await upsertComment(fakeApi({ [list]: { status: 200, json: [planted] }, ...refused }, calls), "o/r", 7, `${MARKER}\nnew`), "created");
  assert.ok(!calls.some((c) => c.method === "PATCH"));

  // Ours is found behind it, and so is one written with a person's token.
  const ours = { id: 42, body: `${MARKER}\nold`, user: { login: "github-actions[bot]", type: "Bot" } };
  const both: Call[] = [];
  await upsertComment(fakeApi({ [list]: { status: 200, json: [planted, ours] } }, both), "o/r", 7, `${MARKER}\nnew`);
  assert.equal(both.at(-1)?.path, "/repos/o/r/issues/comments/42");
  const mine = { id: 50, body: `${MARKER}\nold`, user: { login: "maintainer", type: "User" } };
  const pat: Call[] = [];
  const me = { "GET /user": { status: 200, json: { login: "maintainer" } } };
  await upsertComment(fakeApi({ [list]: { status: 200, json: [planted, mine] }, ...me }, pat), "o/r", 7, `${MARKER}\nnew`);
  assert.equal(pat.at(-1)?.path, "/repos/o/r/issues/comments/50");
});

test("upsertComment creates when none", async () => {
  const calls: Call[] = [];
  const api = fakeApi({ "GET /repos/o/r/issues/7/comments?per_page=100&page=1": { status: 200, json: [] } }, calls);
  assert.equal(await upsertComment(api, "o/r", 7, "hello"), "created");
  assert.deepEqual(calls.at(-1), { method: "POST", path: "/repos/o/r/issues/7/comments", body: { body: "hello" } });
});

test("uploadSarif sends gzip + base64", async () => {
  const calls: Call[] = [];
  await uploadSarif(fakeApi({}, calls), "o/r", '{"version":"2.1.0"}', "abc123", "refs/heads/main");
  const [call] = calls;
  assert.equal(call?.method, "POST");
  assert.equal(call?.path, "/repos/o/r/code-scanning/sarifs");
  const body = call?.body as { commit_sha: string; ref: string; sarif: string; tool_name: string };
  assert.equal(body.commit_sha, "abc123");
  assert.equal(body.ref, "refs/heads/main");
  assert.equal(gunzipSync(Buffer.from(body.sarif, "base64")).toString(), '{"version":"2.1.0"}');
});

test("an HTTP error is thrown with its status", async () => {
  const api = fakeApi({ "POST /repos/o/r/code-scanning/sarifs": { status: 403, json: { message: "Resource not accessible by integration" } } }, []);
  await assert.rejects(uploadSarif(api, "o/r", "{}", "a", "b"), /403/);
});
