/** Checksum and (optional) Sigstore verification of a downloaded binary. */

import { createHash } from "node:crypto";
import { createRequire } from "node:module";

import { RELEASE_REPO } from "./platform.js";

export class ChecksumMismatch extends Error {
  constructor(asset: string, expected: string, actual: string) {
    super(`checksum mismatch for ${asset}: expected ${expected}, got ${actual}; refusing to run it`);
    this.name = "ChecksumMismatch";
  }
}

/** The SHA-256 digest from a `.sha256` file (`sha256sum` output or a bare digest). */
export function parseChecksum(text: string): string {
  const m = /^\s*([0-9a-fA-F]{64})\b/.exec(text);
  if (!m?.[1]) throw new Error("no SHA-256 digest in the checksum file");
  return m[1].toLowerCase();
}

export function sha256(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/** Throw ChecksumMismatch unless `data` hashes to `expected`. */
export function checkDigest(asset: string, data: Uint8Array, expected: string): void {
  const actual = sha256(data);
  if (actual !== expected) throw new ChecksumMismatch(asset, expected, actual);
}

interface InTotoStatement {
  subject?: { digest?: { sha256?: string } }[];
}

/**
 * True when a Sigstore bundle covers the binary with this SHA-256. A DSSE bundle (GitHub
 * build provenance) signs an in-toto statement, not the file: verifying the envelope says
 * nothing about the binary unless one of the statement's subjects carries its digest.
 */
export function bundleSubjectMatches(bundle: unknown, digest: string): boolean {
  const envelope = (bundle as { dsseEnvelope?: { payload?: unknown } } | null)?.dsseEnvelope;
  if (envelope === undefined) return true;
  try {
    const text = Buffer.from(String(envelope.payload), "base64").toString("utf8");
    const statement = JSON.parse(text) as InTotoStatement;
    return (statement.subject ?? []).some((s) => s.digest?.sha256?.toLowerCase() === digest);
  } catch {
    return false;
  }
}

interface SigstoreModule {
  verify(bundle: unknown, data: Buffer | undefined, options: Record<string, string>): Promise<void>;
}

/** The optional `sigstore` peer dependency, if the user installed it. */
function loadSigstore(): SigstoreModule | undefined {
  try {
    return createRequire(import.meta.url)("sigstore") as SigstoreModule;
  } catch {
    return undefined;
  }
}

/**
 * Verify the Sigstore bundle when the optional `sigstore` package is installed.
 * Returns false (checksum only) when it is not; throws when verification fails.
 */
export async function verifySigstore(
  data: Uint8Array,
  bundleJson: string | undefined,
  version: string,
): Promise<boolean> {
  const sigstore = loadSigstore();
  if (sigstore === undefined || bundleJson === undefined) return false;
  const bundle: unknown = JSON.parse(bundleJson);
  if (!bundleSubjectMatches(bundle, sha256(data))) {
    throw new Error("the Sigstore bundle does not cover this binary; refusing to run it");
  }
  const isDsse = (bundle as { dsseEnvelope?: unknown }).dsseEnvelope !== undefined;
  await sigstore.verify(bundle, isDsse ? undefined : Buffer.from(data), {
    certificateIssuer: "https://token.actions.githubusercontent.com",
    certificateIdentityURI: `https://github.com/${RELEASE_REPO}/.github/workflows/binaries.yml@refs/tags/v${version}`,
  });
  return true;
}
