# CLI reference

```text
pluginspector [--version] [--help] COMMAND ...
```

| Command | What it does |
|---|---|
| [`scan TARGET`](#scan) | Scan a plugin folder, file, archive, git URL or marketplace. `pluginspector TARGET` does the same. |
| [`setup`](#setup) | Choose what to turn on, step by step. Shows what each thing needs. |
| [`init`](#init) | Check every change automatically, on GitHub, GitLab or before each commit. |
| [`diff OLD NEW`](#diff) | Report only what a new version adds compared with the approved one. |
| [`batch LIST_FILE`](#batch) | Scan a list of targets, one report each; rerun to resume. |
| [`baseline TARGET`](#baseline) | Accept a plugin's current findings, with a reason. |
| [`card TARGET`](#card) | Print only the capability card. |
| [`inventory`](#inventory) | Scan every plugin installed for each client on this machine. |
| [`rules list`](#rules) | List every rule in the catalog. |
| [`rules explain ID`](#rules) | Explain one rule: what it checks, why, and how to fix it. |

## scan

```text
pluginspector scan [OPTIONS] TARGET
```

`TARGET` is a folder, a single file, an archive (`.zip`, `.vsix`, `.tar`, `.tar.gz`), a git
URL (`https://host/owner/repo`, optionally `#ref`), a marketplace repository, or a published
package: `npm:<name>[@<version>]` or `pypi:<name>[==<version>]` (needs `--online`; the archive
is checked against the registry's digest and unpacked, never installed or run), or MCP Registry
servers: `registry:<snapshot>.json` (the registry API's `{"servers": [...]}` or a list of
`server.json` objects; each server is one report) or `registry:<owner>/<name>` (looked up on
registry.modelcontextprotocol.io; needs `--online`). A server is turned into a portable plugin
whose `mcp.json` launches its packages and remotes, so the MCP rules judge it.

| Option | Meaning |
|---|---|
| `--platform LIST` | Clients to judge the plugin for, comma-separated: `claude`, `bob`, `codex`, `copilot`, `gemini`, `portable`. Default: detected from the manifests the plugin ships, else `portable`. |
| `--details` | Show everything the scan found, one line each, instead of the summary: minor, accepted and inert findings, the full capability card and what could not be read. |
| `--format FMT` | Main output: `terminal` (default), `json`, `markdown`, `sarif`, `html`, `aibom`, `agent` ([for an AI agent](reports.md#agent)). |
| `--output FILE` | Write the main output to a file instead of stdout. |
| `--report FMT=PATH` | Also write a report in another format. Repeatable: `--report json=r.json --report sarif=r.sarif`. |
| `--recursive` | Treat each subdirectory of `TARGET` as one plugin. |
| `--max-plugins N` | Stop after N plugins (marketplaces, `--recursive`). Default 100. |
| `--exclude GLOB` | Skip matching paths. Repeatable. |
| `--jobs N` | Scan the plugins of a `--recursive` folder or a marketplace in N worker processes (1–32, default 1). The report is the same as with `--jobs 1`. The LLM review needs `--jobs 1`. |
| `--follow-sources` | Clone the remote repositories a marketplace lists (and, with `--online`, download its npm sources). Off by default: remote sources are listed and checked for pinning, not fetched. |
| `--follow-links` | Fetch the files and repositories that the plugin tells the agent to use, and scan them too (rule LK1). Only `https` to GitHub, GitLab and Bitbucket; at most 10 links, and one more step deep for files. A repository without plugins, skills or MCP settings is an ordinary software project: it is named, not judged. A repository with more than 2,000 files or 20 MiB is not scanned, and the report says so. Of a whole repository only a DO NOT INSTALL counts against the plugin as a serious problem, because it may use another part. Without the option these links are only named, under "Not checked". |
| `--online` | Look the plugin's pinned dependencies up in [OSV.dev](https://osv.dev) for known vulnerabilities (rule SU1), and ask npm and PyPI whether the packages the plugin depends on, or tells the model to install, exist and when they were first published (rule SU14). Sends package names and versions only; answers are cached for 24 hours. Without it, dependencies are listed in the report but not checked. |
| `--osv-db PATH` | Use an offline OSV snapshot instead of OSV.dev: a folder with `npm/all.zip` and `PyPI/all.zip` as published at `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip` (or those zips extracted to `<ecosystem>/*.json`). Default: `PLUGINSPECTOR_OSV_DB_PATH`. |
| `--inspect-dependencies` | Download the plugin's pinned npm and PyPI dependencies (lockfile versions first, at most 200), check each against the registry's digest, and analyze their code with the code, secrets and signature rules (rule SU8). Implies `--online`. The archives are unpacked and analyzed in a separate process that cannot open network connections or start programs: an audit hook in every case, plus a network namespace on Linux (when the kernel allows one) or `sandbox-exec` on macOS. When only the audit hook was available the report says so (`isolation_reduced`). Nothing is installed or run. |
| `--fail-on SEVERITY` | Exit 1 if any active finding is at or above `low`, `medium`, `high` or `critical`. |
| `--fail-on-incomplete` | Exit 1 if any part of a plugin could not be analyzed. |
| `--min-coverage X` | Exit 1 if less than this share (0.0–1.0) of a plugin's files was analyzed. |
| `--llm-provider NAME` | Review the findings with an LLM you choose (off by default; see [LLM review](llm.md)): `anthropic`, `openai`, `gemini`, `watsonx`, `openai-compatible`, `ollama`, `claude-cli`, `codex-cli`, `gemini-cli`, `copilot-cli`, `bob-cli`. Sends redacted plugin text to that provider. |
| `--llm-model NAME` | Model to use instead of the provider's default. Required for `openai-compatible`. |
| `--llm-base-url URL` | Endpoint for `openai-compatible` (required) or `ollama` (default `http://127.0.0.1:11434`). HTTPS, or `http://` to a loopback host. |
| `--llm-language CODE` | Language for the summary and explanations. Default `en`. |
| `--llm-max-tokens N` | Input-token budget for the whole scan. Default 200,000. |
| `--llm-log FILE` | Write every request sent to the LLM, exactly as sent, to this JSONL file (mode 0600). |
| `--no-llm` | Skip the LLM stage. This is the default; the flag is an error together with `--llm-provider`. |
| `--previous TARGET_OR_REPORT` | The approved version: a JSON report saved earlier (`--format json` or `--report json=…`) or any target. Adds the update-risk rules UP1–UP5 and CX5 (new hooks, new network destinations, changed MCP servers, grown capabilities, content changed without a version bump, loosened tool policies) to the scan and re-scores. Plugins are matched by name; a single plugin on each side always matches. A JSON file that is not a `pluginspector-report/1` report is an error (exit 2). |
| `--baseline FILE` | Findings accepted earlier with `pluginspector baseline`. They stay in the report (marked `baseline`, and as SARIF suppressions) but count for neither the score nor the exit code. Entries past their `expires` date are not applied and are listed in the report's `errors`. Only this path is read: a baseline file inside a scanned plugin is ignored. An unreadable or malformed file is an error (exit 2). |

## setup

```text
pluginspector setup [--list] [--reset] [FOLDER]
```

Asks eight short questions and explains each answer: which AI clients you use, when a scan
should fail, known vulnerabilities (online or offline), an AI review, how much to show, checking
the repository in `FOLDER` (default: the current one) automatically, and letting your AI
assistant scan plugins. `pluginspector --setup` does the same.

| Option | Meaning |
|---|---|
| `--list` | Only print everything you can use: whether it is on, ready or needs something first, what it needs, what it sends, and the command. Also printed when there is no terminal to ask in. |
| `--reset` | Delete the saved choices. |

Nothing is written before the last question. Setup installs nothing, runs no other program and
contacts no server; to see what is there it looks for programs on your `PATH`, for variables that
are set (their values are never shown) and for Ollama on this computer.

### Saved choices

Your answers become the defaults of `scan`, for you only. They are in
`~/.config/pluginspector/settings.yaml` (`$XDG_CONFIG_HOME` and, on Windows, `%APPDATA%` are
respected):

```yaml
platform: claude,bob
fail-on: high
online: true
```

The settings are `platform`, `fail-on`, `fail-on-incomplete`, `details`, `online`, `osv-db`,
`inspect-dependencies` and `follow-links`. Good to know:

- A scan that uses them says so on stderr: `Using your settings: --platform claude,bob …`.
- A value you type wins. To scan once without them: `pluginspector --no-settings ./my-plugin`.
  `PLUGINSPECTOR_NO_SETTINGS=1` turns them off everywhere.
- The GitHub Action, the GitLab and pre-commit templates and the VS Code extension ignore them,
  so a pipeline gives everyone the same result. Other commands (`diff`, `batch`, `inventory`, …)
  do not use them.
- A settings file inside a scanned plugin is never read.
- The [AI review](llm.md) cannot be saved: it sends plugin text away, so you ask for it each time.

## init

```text
pluginspector init [--marketplace | --plugin] [--ci github|gitlab|pre-commit]
                   [--fail-on SEVERITY] [--online] [FOLDER]
```

Writes the GitHub workflow for the repository in `FOLDER` (default: the current one) and says
what to do next. A repository with a `marketplace.json` gets the
[intake recipe](../examples/marketplace-intake/README.md): the scan and comment workflows, an
empty baseline and a first approved report. Any other gets one workflow that scans the plugin
and comments on pull requests. Files that exist are kept as they are.

`--ci gitlab` writes `.gitlab-ci.yml` and `--ci pre-commit` writes `.pre-commit-config.yaml`
instead; if you have that file already, the lines to add are printed. `--fail-on` sets the
severity that fails the check (default `high`). `--online` also looks up known vulnerabilities
there, which sends package names and versions, private ones included, to
OSV.dev, npm and PyPI.

## diff

```text
pluginspector diff [--platform LIST] [output and gate options] OLD NEW
```

Scans `NEW` and reports only the update-risk findings (UP1–UP5, CX5) against `OLD`, scored on
their own. `OLD` is a saved JSON report or any target. Use it to review an update; use
`scan --previous` to gate it, since that also keeps the regular findings.

## batch

```text
pluginspector batch --output-dir DIR [--platform LIST] [--jobs N] [--recursive] [--follow-sources]
                    [--online] [--osv-db PATH] [--baseline FILE] [gate options] LIST_FILE
```

`LIST_FILE` names one target per line (anything `scan` accepts); blank lines and lines starting
with `#` are skipped. Each target gets `DIR/<line>-<target>.json` (or `.error.txt` when it could
not be scanned), and `DIR/summary.json` lists every target with its report file, error, exit
code and verdicts (`"schema": "pluginspector-batch/1"`). Reports are written to a temporary file
and renamed, so a report that exists is complete: run the same command again after an
interruption and only the unfinished targets are scanned. `--jobs N` scans N targets at a time.
The exit code is the highest over all targets (2 if any could not be scanned).

## baseline

```text
pluginspector baseline [--platform LIST] [--output FILE] [--previous TARGET_OR_REPORT]
                       --reason TEXT [--expires YYYY-MM-DD] TARGET
```

Scans `TARGET` and writes every active finding to `FILE` (default
`.pluginspector-baseline.yaml`) with your reason, so later scans with `--baseline FILE` stop
counting them. Each entry names the plugin, rule, file, fingerprint and a hash of the evidence:
a finding still matches after lines move, but not after its evidence changes. Review the file
before committing it; delete entries to un-accept them. With `--previous`, the update-risk
findings against that approved version are accepted too.

```yaml
version: 1
entries:
  - plugin: my-plugin
    rule: HK1
    path: hooks/hooks.json
    fingerprint: 3f2a9c0d1b7e6a54
    evidence_sha256: 9c1e…
    reason: "SessionStart hook only prints a greeting"
    expires: 2027-06-30
```

## card

```text
pluginspector card [--platform LIST] TARGET
```

Prints the capability card alone: what runs automatically, launched processes, network
hosts, credentials read, writes outside the project, model-visible prose and unpinned
sources.

## inventory

```text
pluginspector inventory [OPTIONS]
```

| Option | Meaning |
|---|---|
| `--client LIST` | Only these clients (same names as `--platform`). Default: all. |
| `--project DIR` | Also check project-level plugin locations under this directory. |
| `--format`, `--output`, `--report` | As for `scan`. |
| `--fail-on`, `--fail-on-incomplete`, `--min-coverage` | As for `scan`. |

Where each client keeps installed plugins is listed in [Clients](clients/README.md).

## rules

```text
pluginspector rules list [--format terminal|json]
pluginspector rules explain RULE_ID
```

The same content is in [docs/rules](rules/README.md).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The scan ran and every gate passed. |
| `1` | A gate failed: a plugin is rated DO NOT INSTALL, has an active CRITICAL finding, or failed `--fail-on`, `--fail-on-incomplete` or `--min-coverage`. |
| `2` | The scan could not run: bad usage, target not found, no plugin found, clone failed. |

The two built-in gates (DO NOT INSTALL, active CRITICAL) always apply, so a plain
`pluginspector scan` is already a usable CI check.

## Environment

| Variable | Used by | Meaning |
|---|---|---|
| `PLUGINSPECTOR_BINARY` | npm launcher | Run this binary instead of downloading one. |
| `PLUGINSPECTOR_OSV_DB_PATH` | `scan` | Default for `--osv-db`. |
| `PLUGINSPECTOR_SIGNATURES_DIR` | `scan` | A folder of extra YARA rules (`*.yar`) to match with the built-in pack (rule SG1). See [shared/signatures](../shared/signatures/README.md). |
| `XDG_CACHE_HOME` | npm launcher, `scan --online` | Cache root for downloaded binaries and OSV advisories (default `~/.cache`). |
