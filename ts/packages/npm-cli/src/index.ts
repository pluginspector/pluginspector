#!/usr/bin/env node
/**
 * npm launcher for PluginSpector: fetch the standalone binary for this platform once,
 * check its SHA-256 (and its Sigstore bundle when `sigstore` is installed), then run it
 * with the user's arguments and pass its exit code through.
 */

import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { constants } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assetName, assetUrl, defaultCacheRoot, UnsupportedPlatform } from "./platform.js";
import { checkDigest, parseChecksum, sha256, verifySigstore } from "./verify.js";

export interface EnsureOptions {
  version: string;
  platform: NodeJS.Platform;
  arch: string;
  cacheRoot: string;
  fetchImpl: typeof fetch;
  log: (line: string) => void;
}

/** The release has no asset for this platform (not built yet, or not attached). */
export class AssetMissing extends Error {
  constructor(url: string) {
    super(`download failed: HTTP 404 for ${url}`);
    this.name = "AssetMissing";
  }
}

async function download(fetchImpl: typeof fetch, url: string): Promise<Uint8Array> {
  const res = await fetchImpl(url);
  if (res.status === 404) throw new AssetMissing(url);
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

/**
 * Whether the cached binary still hashes to the digest recorded when it was verified. A
 * file that changed after download, or one with no record, is not run: it is fetched again.
 */
function cacheIntact(target: string): boolean {
  try {
    return sha256(readFileSync(target)) === readFileSync(`${target}.sha256`, "utf8").trim();
  } catch {
    return false;
  }
}

/** Path of a verified binary for this platform, downloading it into the cache if needed. */
export async function ensureBinary(o: EnsureOptions): Promise<string> {
  const asset = assetName(o.platform, o.arch, o.version);
  const dir = join(o.cacheRoot, o.version);
  const target = join(dir, asset);
  if (existsSync(target)) {
    if (cacheIntact(target)) return target;
    o.log("pluginspector: the cached binary does not match its recorded digest; downloading it again");
    rmSync(target, { force: true });
  }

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
  // The digest is recorded first: a binary without its record is treated as unverified.
  mkdirSync(dir, { recursive: true });
  writeFileSync(`${target}.sha256`, `${expected}\n`);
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

export interface MainDeps {
  env: NodeJS.ProcessEnv;
  version: string;
  platform: NodeJS.Platform;
  arch: string;
  cacheRoot: string;
  fetchImpl: typeof fetch;
  spawn: (cmd: string, args: readonly string[], options: { stdio: "inherit" }) => SpawnSyncReturns<Buffer>;
  log: (line: string) => void;
}

function defaultDeps(): MainDeps {
  return {
    env: process.env,
    version: packageVersion(),
    platform: process.platform,
    arch: process.arch,
    cacheRoot: defaultCacheRoot(),
    fetchImpl: fetch,
    spawn: (cmd, args, options) => spawnSync(cmd, [...args], options),
    log: (line) => process.stderr.write(`${line}\n`),
  };
}

function exitCode(r: SpawnSyncReturns<Buffer>): number {
  if (r.signal) return 128 + (constants.signals[r.signal] ?? 0);
  return r.status ?? 1;
}

/** Run the Python package through uv when no prebuilt binary can be used. */
function runWithUvx(argv: string[], d: MainDeps, reason: string): number {
  d.log(`pluginspector: ${reason}; running the Python package with uvx instead`);
  const r = d.spawn("uvx", ["--from", `pluginspector==${d.version}`, "pluginspector", ...argv], {
    stdio: "inherit",
  });
  if ((r.error as NodeJS.ErrnoException | undefined)?.code === "ENOENT") {
    d.log(
      "pluginspector: uv is not installed. Install it (https://docs.astral.sh/uv/) " +
        `or install the Python package: pipx install pluginspector==${d.version}`,
    );
    return 2;
  }
  if (r.error) throw r.error;
  return exitCode(r);
}

export async function main(argv: string[], deps: MainDeps = defaultDeps()): Promise<number> {
  let binary = deps.env.PLUGINSPECTOR_BINARY;
  if (!binary) {
    try {
      binary = await ensureBinary(deps);
    } catch (err) {
      // Only a binary that does not exist falls back. A checksum or signature failure is an
      // error: it can mean the download was tampered with.
      if (err instanceof UnsupportedPlatform || err instanceof AssetMissing) {
        return runWithUvx(argv, deps, err.message);
      }
      throw err;
    }
  }
  const r = deps.spawn(binary, argv, { stdio: "inherit" });
  if (r.error) throw r.error;
  return exitCode(r);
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
