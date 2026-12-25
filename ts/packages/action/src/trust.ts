/**
 * What a pull request from a fork may decide about its own scan: nothing.
 *
 * The checkout of such a pull request is written by the submitter, the baseline and the
 * approved report in it included, so those two are read from the base branch instead.
 * People who can push a branch to the repository itself are trusted, as they are for merging.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, isAbsolute, join, relative, resolve, sep } from "node:path";

import { type Api, HttpError } from "./github.js";

type Env = Record<string, string | undefined>;

export interface PullRequest {
  number: number | null;
  baseRef: string;
  fromFork: boolean;
}

interface Repo {
  full_name?: string;
}

interface Event {
  pull_request?: {
    number?: number;
    head?: { repo?: Repo | null };
    base?: { ref?: string; repo?: Repo | null };
  };
}

export function readPullRequest(env: Env): PullRequest | null {
  if (!env.GITHUB_EVENT_PATH || !env.GITHUB_EVENT_NAME?.startsWith("pull_request")) return null;
  let pr: Event["pull_request"];
  try {
    pr = (JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf8")) as Event).pull_request;
  } catch {
    pr = undefined;
  }
  const head = pr?.head?.repo?.full_name;
  const base = pr?.base?.repo?.full_name ?? env.GITHUB_REPOSITORY;
  return {
    number: pr?.number ?? null,
    baseRef: pr?.base?.ref ?? env.GITHUB_BASE_REF ?? "",
    // A deleted fork has no head repository: unknown is not trusted.
    fromFork: head === undefined || base === undefined || head.toLowerCase() !== base.toLowerCase(),
  };
}

/**
 * The file `path` names, as it is on the base branch: the path of a copy in `dir`, or "" when
 * only the pull request has it. Anything that is not a file of the repository (a URL, a path
 * outside the workspace) did not come from the submitter and is returned as it is.
 */
export async function fromBase(
  api: Api, repo: string, ref: string, cwd: string, path: string, dir: string,
): Promise<string> {
  if (!path || path.includes("://") || path.startsWith("git@")) return path;
  const full = resolve(cwd, path);
  const rel = relative(cwd, full);
  if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return path;
  if (!ref) throw new Error("the pull request's base branch is unknown");
  if (rel === "") throw new Error(`${path} is the whole pull request, not a reviewed file`);

  const url = `/repos/${repo}/contents/${rel.split(sep).map(encodeURIComponent).join("/")}?ref=${encodeURIComponent(ref)}`;
  // The object media type names the blob of a file of any size, and tells a folder from a file.
  const found = await api.request("GET", url, undefined, "application/vnd.github.object+json");
  if (found.status === 404) return existsSync(full) ? "" : path;
  if (found.status >= 400) throw new HttpError("GET", url, found.status, "");
  const { type, sha } = (found.json ?? {}) as { type?: string; sha?: string };
  if (type !== "file" || !sha) throw new Error(`${path} is not a plain file on ${ref}`);
  const blobUrl = `/repos/${repo}/git/blobs/${sha}`;
  const blob = await api.request("GET", blobUrl);
  const content = (blob.json as { content?: unknown } | null)?.content;
  if (blob.status >= 400 || typeof content !== "string") throw new HttpError("GET", blobUrl, blob.status, "");
  mkdirSync(dir, { recursive: true });
  const copy = join(dir, basename(rel));
  writeFileSync(copy, Buffer.from(content, "base64"));
  return copy;
}
