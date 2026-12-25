/** The GitHub REST calls the Action makes: upload SARIF, and create or update a comment. */

import { gzipSync } from "node:zlib";

export interface ApiResponse {
  status: number;
  json: unknown;
}

export interface Api {
  request(method: string, path: string, body?: unknown, accept?: string): Promise<ApiResponse>;
}

export class HttpError extends Error {
  constructor(method: string, path: string, status: number, message: string) {
    super(`${method} ${path}: HTTP ${status}${message ? ` (${message})` : ""}`);
    this.name = "HttpError";
  }
}

export function makeApi(token: string, fetchImpl: typeof fetch, base = "https://api.github.com"): Api {
  return {
    async request(method, path, body, accept = "application/vnd.github+json") {
      const res = await fetchImpl(`${base}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          accept,
          "x-github-api-version": "2022-11-28",
          "user-agent": "pluginspector-action",
          ...(body === undefined ? {} : { "content-type": "application/json" }),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      const text = await res.text();
      let json: unknown = null;
      try {
        json = text ? JSON.parse(text) : null;
      } catch {
        json = null;
      }
      return { status: res.status, json };
    },
  };
}

export async function call(api: Api, method: string, path: string, body?: unknown): Promise<unknown> {
  const res = await api.request(method, path, body);
  if (res.status >= 400) {
    const message = (res.json as { message?: unknown } | null)?.message;
    throw new HttpError(method, path, res.status, typeof message === "string" ? message : "");
  }
  return res.json;
}

export async function uploadSarif(api: Api, repo: string, sarif: string, sha: string, ref: string): Promise<void> {
  await call(api, "POST", `/repos/${repo}/code-scanning/sarifs`, {
    commit_sha: sha,
    ref,
    sarif: gzipSync(Buffer.from(sarif, "utf8")).toString("base64"),
    tool_name: "PluginSpector",
  });
}

interface Comment {
  id: number;
  body?: string;
  user?: { login?: string; type?: string } | null;
}

/**
 * The marked comment that is ours. Anyone can post a comment that starts with the marker, and
 * its author can edit it after we fill it in, so the author must be a bot or this token's user.
 */
async function findOwn(api: Api, marked: Comment[]): Promise<Comment | undefined> {
  const bot = marked.find((c) => c.user?.type === "Bot");
  if (bot || marked.length === 0) return bot;
  const me = await api.request("GET", "/user"); // refused for a workflow's own token
  const login = me.status === 200 ? (me.json as { login?: string } | null)?.login : undefined;
  return login === undefined ? undefined : marked.find((c) => c.user?.login === login);
}

export async function upsertComment(api: Api, repo: string, issue: number, body: string): Promise<"created" | "updated"> {
  const marker = body.split("\n", 1)[0] ?? body;
  const marked: Comment[] = [];
  for (let page = 1; page <= 10; page++) {
    const comments = (await call(api, "GET", `/repos/${repo}/issues/${issue}/comments?per_page=100&page=${page}`)) as
      | Comment[]
      | null;
    if (!Array.isArray(comments) || comments.length === 0) break;
    marked.push(...comments.filter((c) => typeof c.body === "string" && c.body.startsWith(marker)));
    if (comments.length < 100) break;
  }
  const mine = await findOwn(api, marked);
  if (mine) {
    await call(api, "PATCH", `/repos/${repo}/issues/comments/${mine.id}`, { body });
    return "updated";
  }
  await call(api, "POST", `/repos/${repo}/issues/${issue}/comments`, { body });
  return "created";
}
