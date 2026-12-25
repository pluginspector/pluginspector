/** The GitHub REST calls the Action makes: upload SARIF, and create or update a comment. */
import { gzipSync } from "node:zlib";
export class HttpError extends Error {
    constructor(method, path, status, message) {
        super(`${method} ${path}: HTTP ${status}${message ? ` (${message})` : ""}`);
        this.name = "HttpError";
    }
}
export function makeApi(token, fetchImpl, base = "https://api.github.com") {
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
            let json = null;
            try {
                json = text ? JSON.parse(text) : null;
            }
            catch {
                json = null;
            }
            return { status: res.status, json };
        },
    };
}
export async function call(api, method, path, body) {
    const res = await api.request(method, path, body);
    if (res.status >= 400) {
        const message = res.json?.message;
        throw new HttpError(method, path, res.status, typeof message === "string" ? message : "");
    }
    return res.json;
}
export async function uploadSarif(api, repo, sarif, sha, ref) {
    await call(api, "POST", `/repos/${repo}/code-scanning/sarifs`, {
        commit_sha: sha,
        ref,
        sarif: gzipSync(Buffer.from(sarif, "utf8")).toString("base64"),
        tool_name: "PluginSpector",
    });
}
/**
 * The marked comment that is ours. Anyone can post a comment that starts with the marker, and
 * its author can edit it after we fill it in, so the author must be a bot or this token's user.
 */
async function findOwn(api, marked) {
    const bot = marked.find((c) => c.user?.type === "Bot");
    if (bot || marked.length === 0)
        return bot;
    const me = await api.request("GET", "/user"); // refused for a workflow's own token
    const login = me.status === 200 ? me.json?.login : undefined;
    return login === undefined ? undefined : marked.find((c) => c.user?.login === login);
}
export async function upsertComment(api, repo, issue, body) {
    const marker = body.split("\n", 1)[0] ?? body;
    const marked = [];
    for (let page = 1; page <= 10; page++) {
        const comments = (await call(api, "GET", `/repos/${repo}/issues/${issue}/comments?per_page=100&page=${page}`));
        if (!Array.isArray(comments) || comments.length === 0)
            break;
        marked.push(...comments.filter((c) => typeof c.body === "string" && c.body.startsWith(marker)));
        if (comments.length < 100)
            break;
    }
    const mine = await findOwn(api, marked);
    if (mine) {
        await call(api, "PATCH", `/repos/${repo}/issues/comments/${mine.id}`, { body });
        return "updated";
    }
    await call(api, "POST", `/repos/${repo}/issues/${issue}/comments`, { body });
    return "created";
}
