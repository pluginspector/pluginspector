/**
 * Post a report that another workflow run saved. A pull request from a fork gets a read-only
 * token, so its own run cannot comment; a `workflow_run` workflow, which always runs the
 * default branch's code, can. It must not believe the saved report blindly: whoever may edit
 * the workflow in a pull request may write any report.
 */

import { existsSync, readFileSync } from "node:fs";

import { commentBody } from "./comment.js";
import { type Api, call, upsertComment } from "./github.js";

type Env = Record<string, string | undefined>;

interface Run {
  event?: string;
  head_sha?: string;
  head_branch?: string;
  html_url?: string;
  head_repository?: { full_name?: string; owner?: { login?: string } } | null;
}

interface Pull {
  number: number;
  state?: string;
  head: { sha: string; repo?: { full_name?: string } | null };
}

const PAGE = 100;
const MAX_PAGES = 30; // GitHub lists at most 3,000 files of a pull request.

/** True when the pull request changes the workflows, or too many files to be sure it does not. */
export async function changesWorkflows(api: Api, repo: string, number: number): Promise<boolean> {
  for (let page = 1; page <= MAX_PAGES; page++) {
    const files = (await call(api, "GET", `/repos/${repo}/pulls/${number}/files?per_page=${PAGE}&page=${page}`)) as {
      filename?: string;
      previous_filename?: string;
    }[];
    if (!Array.isArray(files)) return true;
    const names = files.flatMap((f) => [f.filename ?? "", f.previous_filename ?? ""]);
    if (names.some((n) => n.toLowerCase().startsWith(".github/"))) return true;
    if (files.length < PAGE) return false;
  }
  return true;
}

function runLink(run: Run): string {
  return run.html_url ? ` ([scan run](${run.html_url}))` : "";
}

/** Post the saved report on the pull request it is about; returns what happened, for the log. */
export async function postSaved(env: Env, api: Api, repo: string, path: string): Promise<string> {
  if (env.GITHUB_EVENT_NAME !== "workflow_run" || !env.GITHUB_EVENT_PATH) {
    throw new Error("comment-from only works in a workflow that runs on workflow_run");
  }
  const run = (JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf8")) as { workflow_run?: Run }).workflow_run ?? {};
  if (run.event !== "pull_request") return "the scan was not for a pull request: nothing to post";
  const from = run.head_repository;
  if (!run.head_sha || !run.head_branch || !from?.full_name || !from.owner?.login) {
    return "the pull request's branch is gone: nothing to post";
  }

  // The event says nothing about a fork's pull request, and the saved files are not to be
  // believed about it, so ask GitHub which open one has this commit at its head.
  const head = encodeURIComponent(`${from.owner.login}:${run.head_branch}`);
  const open = (await call(api, "GET", `/repos/${repo}/pulls?state=open&head=${head}&per_page=${PAGE}`)) as Pull[];
  const pulls = open.filter((p) => p.head.sha === run.head_sha && p.head.repo?.full_name === from.full_name);
  const [pull] = pulls;
  if (!pull) return "no open pull request has this commit any more: nothing to post";
  if (pulls.length > 1) return "several pull requests have this commit: see each one's checks instead";

  const edited = await changesWorkflows(api, repo, pull.number);
  // The file list is of the newest commit: it says nothing about this one after another push.
  const now = (await call(api, "GET", `/repos/${repo}/pulls/${pull.number}`)) as Pull;
  if (now.head.sha !== run.head_sha) return "the pull request has newer commits: their own scan will be posted";

  let markdown: string;
  if (edited) {
    markdown =
      "# PluginSpector report\n\n**Not verified.** This pull request changes files in `.github/` (or too many files to " +
      "check), so it could have changed the scan itself. A maintainer has to review those changes and scan the plugin " +
      `separately, whatever the check says${runLink(run)}.\n`;
  } else if (existsSync(path)) {
    markdown = readFileSync(path, "utf8");
  } else {
    markdown = `# PluginSpector report\n\n**The scan did not finish**, so there is no verdict${runLink(run)}.\n`;
  }
  const done = await upsertComment(api, repo, pull.number, commentBody(markdown));
  return `${done} the comment on #${pull.number}`;
}
