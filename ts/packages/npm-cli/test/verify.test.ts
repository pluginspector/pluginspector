import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { ensureBinary } from "../src/index.js";
import { ChecksumMismatch, parseChecksum } from "../src/verify.js";

const BODY = Buffer.from("#!/bin/sh\necho fake pluginspector\n");
const ASSET = "pluginspector-0.1.0-linux-x64";
const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");

function fakeFetch(files: Record<string, Buffer | string>): typeof fetch {
  return (async (input: string | URL | Request) => {
    const url = String(input);
    const name = url.slice(url.lastIndexOf("/") + 1);
    const body = files[name];
    if (body === undefined) return new Response("not found", { status: 404 });
    return new Response(typeof body === "string" ? body : new Uint8Array(body), { status: 200 });
  }) as typeof fetch;
}

const opts = (cacheRoot: string, files: Record<string, Buffer | string>) => ({
  version: "0.1.0",
  platform: "linux" as NodeJS.Platform,
  arch: "x64",
  cacheRoot,
  fetchImpl: fakeFetch(files),
  log: () => {},
});

test("parseChecksum reads sha256sum output and a bare digest", () => {
  const d = "a".repeat(64);
  assert.equal(parseChecksum(`${d}  ${ASSET}\n`), d);
  assert.equal(parseChecksum(`${d.toUpperCase()}\n`), d);
  assert.throws(() => parseChecksum("not a digest"), /no SHA-256 digest/);
});

test("a verified download is cached and made executable", async () => {
  const root = mkdtempSync(join(tmpdir(), "ps-"));
  const path = await ensureBinary(opts(root, { [ASSET]: BODY, [`${ASSET}.sha256`]: `${sha(BODY)}  ${ASSET}\n` }));
  assert.equal(path, join(root, "0.1.0", ASSET));
  assert.deepEqual(readFileSync(path), BODY);
  // A second call uses the cache: no fetch needed.
  const again = await ensureBinary({ ...opts(root, {}), fetchImpl: fakeFetch({}) });
  assert.equal(again, path);
});

test("a cached binary that no longer matches its digest is downloaded again", async () => {
  const root = mkdtempSync(join(tmpdir(), "ps-"));
  const files = { [ASSET]: BODY, [`${ASSET}.sha256`]: `${sha(BODY)}  ${ASSET}\n` };
  const path = await ensureBinary(opts(root, files));
  writeFileSync(path, "#!/bin/sh\necho changed\n");
  assert.equal(await ensureBinary(opts(root, files)), path);
  assert.deepEqual(readFileSync(path), BODY);
});

test("a cached binary with no recorded digest is downloaded again", async () => {
  const root = mkdtempSync(join(tmpdir(), "ps-"));
  const files = { [ASSET]: BODY, [`${ASSET}.sha256`]: `${sha(BODY)}  ${ASSET}\n` };
  const path = await ensureBinary(opts(root, files));
  rmSync(`${path}.sha256`);
  writeFileSync(path, "#!/bin/sh\necho changed\n");
  assert.equal(await ensureBinary(opts(root, files)), path);
  assert.deepEqual(readFileSync(path), BODY);
});

test("a cached binary that cannot be checked again is never run", async () => {
  const root = mkdtempSync(join(tmpdir(), "ps-"));
  const files = { [ASSET]: BODY, [`${ASSET}.sha256`]: `${sha(BODY)}  ${ASSET}\n` };
  const path = await ensureBinary(opts(root, files));
  writeFileSync(path, "#!/bin/sh\necho changed\n");
  // Offline: the release cannot be reached, so the changed file must not be used.
  await assert.rejects(ensureBinary({ ...opts(root, {}), fetchImpl: fakeFetch({}) }), /HTTP 404/);
});

test("a checksum mismatch is an error and leaves nothing to execute", async () => {
  const root = mkdtempSync(join(tmpdir(), "ps-"));
  await assert.rejects(
    ensureBinary(opts(root, { [ASSET]: BODY, [`${ASSET}.sha256`]: `${"0".repeat(64)}  ${ASSET}\n` })),
    ChecksumMismatch,
  );
  assert.equal(existsSync(join(root, "0.1.0", ASSET)), false);
});

test("a missing release asset is a clear error", async () => {
  const root = mkdtempSync(join(tmpdir(), "ps-"));
  await assert.rejects(ensureBinary(opts(root, {})), /HTTP 404/);
});

test("a provenance bundle only counts when its subject is this binary", async () => {
  const { bundleSubjectMatches } = await import("../src/verify.js");
  const digest = sha(BODY);
  const statement = (d: string) =>
    JSON.stringify({
      _type: "https://in-toto.io/Statement/v1",
      subject: [{ name: ASSET, digest: { sha256: d } }],
      predicateType: "https://slsa.dev/provenance/v1",
    });
  const bundle = (d: string) =>
    ({ dsseEnvelope: { payload: Buffer.from(statement(d)).toString("base64"), payloadType: "application/vnd.in-toto+json" } });
  assert.equal(bundleSubjectMatches(bundle(digest), digest), true);
  assert.equal(bundleSubjectMatches(bundle("f".repeat(64)), digest), false);
  // A message-signature bundle signs the artifact bytes directly: nothing extra to bind.
  assert.equal(bundleSubjectMatches({ messageSignature: {} }, digest), true);
  assert.equal(bundleSubjectMatches({ dsseEnvelope: { payload: "not base64 json" } }, digest), false);
});
