import { strict as assert } from "node:assert";
import type { SpawnSyncReturns } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { main, type MainDeps } from "../src/index.js";

type Call = { cmd: string; args: string[] };

function fakeSpawn(calls: Call[], result: Partial<SpawnSyncReturns<Buffer>>): MainDeps["spawn"] {
  return ((cmd: string, args: readonly string[]) => {
    calls.push({ cmd, args: [...args] });
    return { status: 0, signal: null, pid: 1, output: [], stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), ...result };
  }) as MainDeps["spawn"];
}

function fetchFrom(files: Record<string, Buffer | string>): typeof fetch {
  return (async (input: string | URL | Request) => {
    const url = String(input);
    const body = files[url.slice(url.lastIndexOf("/") + 1)];
    if (body === undefined) return new Response("not found", { status: 404 });
    return new Response(typeof body === "string" ? body : new Uint8Array(body), { status: 200 });
  }) as typeof fetch;
}

function deps(over: Partial<MainDeps>, calls: Call[], spawnResult: Partial<SpawnSyncReturns<Buffer>> = {}): MainDeps {
  return {
    env: {},
    version: "0.1.0",
    platform: "linux",
    arch: "x64",
    cacheRoot: mkdtempSync(join(tmpdir(), "ps-")),
    fetchImpl: fetchFrom({}),
    spawn: fakeSpawn(calls, spawnResult),
    log: () => {},
    ...over,
  };
}

const UVX_ARGS = ["--from", "pluginspector==0.1.0", "pluginspector", "scan", "."];

test("a release without this platform's binary falls back to uvx", async () => {
  const calls: Call[] = [];
  const code = await main(["scan", "."], deps({}, calls));
  assert.equal(code, 0);
  assert.deepEqual(calls, [{ cmd: "uvx", args: UVX_ARGS }]);
});

test("an unsupported platform falls back to uvx", async () => {
  const calls: Call[] = [];
  await main(["scan", "."], deps({ platform: "freebsd", arch: "x64" }, calls));
  assert.deepEqual(calls, [{ cmd: "uvx", args: UVX_ARGS }]);
});

test("macOS runs through uvx without asking GitHub for a binary", async () => {
  const calls: Call[] = [];
  const fetchImpl = (async () => {
    throw new Error("fetched");
  }) as typeof fetch;
  await main(["scan", "."], deps({ platform: "darwin", arch: "arm64", fetchImpl }, calls));
  assert.deepEqual(calls, [{ cmd: "uvx", args: UVX_ARGS }]);
});

test("without uv the fallback says how to install, and exits 2", async () => {
  const calls: Call[] = [];
  const lines: string[] = [];
  const enoent = Object.assign(new Error("spawn uvx ENOENT"), { code: "ENOENT" });
  const code = await main(["scan", "."], deps({ log: (l) => lines.push(l) }, calls, { error: enoent, status: null }));
  assert.equal(code, 2);
  assert.match(lines.join("\n"), /pipx install pluginspector==0\.1\.0/);
});

test("a checksum mismatch is an error, never a fallback", async () => {
  const calls: Call[] = [];
  const asset = "pluginspector-0.1.0-linux-x64";
  const fetchImpl = fetchFrom({ [asset]: Buffer.from("x"), [`${asset}.sha256`]: `${"0".repeat(64)}  ${asset}\n` });
  await assert.rejects(main(["--version"], deps({ fetchImpl }, calls)), /checksum mismatch/);
  assert.deepEqual(calls, []);
});

test("a verified binary runs with the user's arguments and its exit code", async () => {
  const calls: Call[] = [];
  const asset = "pluginspector-0.1.0-linux-x64";
  const body = Buffer.from("#!/bin/sh\n");
  const sha = createHash("sha256").update(body).digest("hex");
  const fetchImpl = fetchFrom({ [asset]: body, [`${asset}.sha256`]: `${sha}  ${asset}\n` });
  const d = deps({ fetchImpl }, calls, { status: 1 });
  assert.equal(await main(["scan", "x"], d), 1);
  assert.equal(calls.length, 1);
  assert.equal(calls[0]?.cmd, join(d.cacheRoot, "0.1.0", asset));
  assert.deepEqual(calls[0]?.args, ["scan", "x"]);
});

test("PLUGINSPECTOR_BINARY skips the download", async () => {
  const calls: Call[] = [];
  await main(["--version"], deps({ env: { PLUGINSPECTOR_BINARY: "/opt/ps" } }, calls));
  assert.deepEqual(calls, [{ cmd: "/opt/ps", args: ["--version"] }]);
});

test("a binary killed by a signal exits 128 + the signal number", async () => {
  const calls: Call[] = [];
  const code = await main([], deps({ env: { PLUGINSPECTOR_BINARY: "/opt/ps" } }, calls, { status: null, signal: "SIGTERM" }));
  assert.equal(code, 143);
});
