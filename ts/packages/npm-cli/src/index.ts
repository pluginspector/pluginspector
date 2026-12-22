#!/usr/bin/env node
/**
 * npm launcher for PluginSpector: fetch the standalone binary for this platform once,
 * check its SHA-256 (and its Sigstore bundle when `sigstore` is installed), then run it
 * with the user's arguments and pass its exit code through.
 */

import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assetName, assetUrl, defaultCacheRoot } from "./platform.js";
import { checkDigest, parseChecksum, verifySigstore } from "./verify.js";

export interface EnsureOptions {
  version: string;
  platform: NodeJS.Platform;
  arch: string;
  cacheRoot: string;
  fetchImpl: typeof fetch;
  log: (line: string) => void;
}

async function download(fetchImpl: typeof fetch, url: string): Promise<Uint8Array> {
  const res = await fetchImpl(url);
  if (!res.ok) throw new Error(`download failed: HTTP ${res.status} for ${url}`);
  return new Uint8Array(await res.arrayBuffer());
}

async function tryDownloadText(fetchImpl: typeof fetch, url: string): Promise<string | undefined> {
  try {
    const res = await fetchImpl(url);
    return res.ok ? await res.text() : undefined;
  } catch {
    return undefined;
  }
}

/** Path of a verified binary for this platform, downloading it into the cache if needed. */
export async function ensureBinary(o: EnsureOptions): Promise<string> {
  const asset = assetName(o.platform, o.arch, o.version);
  const dir = join(o.cacheRoot, o.version);
  const target = join(dir, asset);
  if (existsSync(target)) return target;

  const url = assetUrl(o.version, asset);
  o.log(`pluginspector: downloading ${url}`);
  const data = await download(o.fetchImpl, url);
  const expected = parseChecksum(new TextDecoder().decode(await download(o.fetchImpl, `${url}.sha256`)));
  checkDigest(asset, data, expected);
  const bundle = await tryDownloadText(o.fetchImpl, `${url}.sigstore.json`);
  if (!(await verifySigstore(data, bundle, o.version))) {
    o.log("pluginspector: checked the SHA-256 only (install `sigstore` to verify the signature too)");
  }

  // Write next to the target and rename, so a half-written or unverified file is never run.
  mkdirSync(dir, { recursive: true });
  const partial = `${target}.partial-${process.pid}`;
  writeFileSync(partial, data);
  if (o.platform !== "win32") chmodSync(partial, 0o755);
  renameSync(partial, target);
  return target;
}

function packageVersion(): string {
  const pkg = join(dirname(fileURLToPath(import.meta.url)), "..", "package.json");
  return (JSON.parse(readFileSync(pkg, "utf8")) as { version: string }).version;
}

export async function main(argv: string[]): Promise<number> {
  let binary = process.env.PLUGINSPECTOR_BINARY;
  if (!binary) {
    binary = await ensureBinary({
      version: packageVersion(),
      platform: process.platform,
      arch: process.arch,
      cacheRoot: defaultCacheRoot(),
      fetchImpl: fetch,
      log: (line) => process.stderr.write(`${line}\n`),
    });
  }
  const r = spawnSync(binary, argv, { stdio: "inherit" });
  if (r.error) throw r.error;
  if (r.signal) return 128 + 1;
  return r.status ?? 1;
}

/** True when run as the `pluginspector` bin (npm links it, so compare real paths). */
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
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (err: unknown) => {
      process.stderr.write(`pluginspector: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(2);
    },
  );
}
