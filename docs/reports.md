# Reports and scoring

## What each format is for

| Format | For | What it shows |
|---|---|---|
| terminal | a person running a scan | Verdict, reason, abilities, then each problem with its fix. `--details` for everything. |
| `markdown` | a pull request | The same, as a comment: what needs a decision first, unchanged and safe plugins folded. |
| `html` | someone deciding on a plugin | The same, as one page to open, print or attach. |
| `json`, `sarif`, `aibom` | other tools | Everything, in a stable structure. |

Two rules that match the same place are shown as one problem, and a rule that matches many
places is explained once. JSON and SARIF keep every finding.

## What a report contains

For each plugin found in the target:

- **plugin**: name, version, the clients it was judged for (`targets`, and whether they
  were auto-detected), its components (skills, hooks, MCP servers, commands, agents,
  modes, rules, docs …) and, for each component, which client loads it and how.
- **findings**: rule ID, title, severity, confidence, message, component, file and line,
  masked evidence, and whether the finding is **inert** (see below).
- **risk_assessment**: score 0–100, severity band, verdict, and the reasons that forced
  a verdict.
- **capability_card**: what the plugin can do once installed.
- **change**: `new`, `changed` or `unchanged` against the approved version (`--previous`).
- **analysis_completeness**: whether everything was analyzed, the share of files that
  were, and an issue for each thing that was not.

## Verdict and score

Each finding contributes points:

```text
points = severity points × confidence × component multiplier
```

| Severity | Points |
|---|---|
| CRITICAL | 50 |
| HIGH | 25 |
| MEDIUM | 10 |
| LOW | 5 |

| Component | Multiplier | Why |
|---|---|---|
| hook | 1.5 | runs on its own, often without asking |
| script or binary that something runs automatically, stdio MCP server | 1.3 | code that starts without you |
| script or binary run only on demand | 1.0 | the agent has to run it, behind its permission prompt |
| doc or asset nothing loaded points at | 0.5 | read by people, not by the client |
| anything no target client loads | 0.5 | it never runs (see inert findings) |
| everything else | 1.0 | |

Repeats of the same rule diminish: the strongest hit counts fully, the next half, then a
quarter, and so on. The total is rounded and capped at 100.

| Score | Band | Verdict |
|---|---|---|
| 0–20 | LOW | SAFE |
| 21–50 | MEDIUM | CAUTION |
| 51–80 | HIGH | DO NOT INSTALL |
| 81–100 | CRITICAL | DO NOT INSTALL |

Three overrides:

- An **active CRITICAL** finding makes the verdict DO NOT INSTALL whatever the score.
- Without any CRITICAL, DO NOT INSTALL needs **one strong finding**: HIGH, with a confidence of
  at least 0.6. Many weak signals stop at CAUTION. Asking openly for every shell command
  (CM1) is never the strong one, because honest plugins ask for it too.
- An **incomplete** scan is never SAFE: it becomes CAUTION with the reason
  `scan incomplete`.

## Reach and inert findings

A plugin can ship files for several clients. Each client loads only some of them (the
rules are in [Clients](clients/README.md)). A finding in a file that none of the target
clients loads is **inert**: it is capped at LOW, tagged `inert`, keeps its original
severity in `original_severity`, and cannot force a verdict. If an inert finding was HIGH
or CRITICAL, one CX4 note points at the file, because the plugin would be dangerous on a
client you did not name.

Scan for every client you actually use: `--platform claude,bob,codex`.

## Confidence

Every finding has a confidence between 0 and 1. Text that only quotes a dangerous
instruction (inside a fenced code block of a README, or in a quoted example) gets half
confidence, so security guides that warn about `curl | sh` do not score like plugins
that do it. Heuristic rules start lower; the rule pages say how each one is set.

## Capability card

| Field | Meaning |
|---|---|
| `runs_automatically` | Hooks, MCP servers and LSP servers the client starts without asking. |
| `launches_processes` | Commands the plugin starts (hook commands, MCP launch commands, scripts). |
| `launches_optional` | Those of them that start only when the agent uses the plugin's code, or after you trust a hook. |
| `connects_by_default` | Hosts it can contact without the agent deciding it: remote MCP servers, and code that starts by itself. |
| `connects_optional` | Hosts only code that the agent has to run can contact. |
| `names_hosts` | Hosts that only appear in text or code, with no connection seen. |
| `network` | All of these hosts together. |
| `reads_credentials` | Credential files and secret environment variables it reads. |
| `writes_outside_project` | Paths outside the project it writes to. |
| `model_visible_prose` | How many characters of text each component puts in front of the model. |
| `unpinned_sources` | Packages or images launched without a pinned version. |

A host in code that uses the network counts as one the code *can* contact. A scan does not run the
code, so it cannot say whether or when that happens.

## What a scan did not check

`not_checked` lists what the plugin uses that is not in its files. It is shown next to the verdict,
because finding nothing in the files says nothing about these. It does not change the verdict, and
the scan is still complete.

| `kind` | Meaning |
|---|---|
| `package` | Code it downloads when it runs (`npx`, `uvx`, a container image). The package was not opened. |
| `program` | Software that has to be on your computer already, such as a language server. |
| `server` | A remote server. What happens to your data there cannot be seen from here. |
| `address` | Code that uses the network, but the address is not written in it. |
| `link` | A file or repository that it tells the agent to use. Add `--follow-links` to scan it too. |

With `--follow-links`, `followed_links` lists each one that was fetched: its `address`, the `file` and
`line` with the link, and its own `verdict`, or an `error` when it could not be opened.

SAFE means that no known problem was found in the files. It is not a certificate.

## Scan completeness

PluginSpector records what it could not analyze instead of guessing. Each issue has a
`reason`, for example:

| Reason | Meaning |
|---|---|
| `file_too_large` | Over the per-file limit (5 MiB); not parsed. |
| `total_size_limit` | The target exceeded the total size limit (100 MiB). |
| `parse_error` | A manifest or source file could not be parsed. |
| `too_deeply_nested` | JSON, YAML or TOML (or front matter) nested more than 100 levels deep; not parsed. A client may still load it, so the scan is incomplete. |
| `unsafe_member` | An archive member with an absolute path, `..`, or a link out of the tree; skipped. |
| `unreadable_member` | An archive member that cannot be read or written (corrupt data, an unsupported compression method, encryption, or a name the file system refuses); skipped. |
| `special_file` | A device, FIFO or socket; skipped. |
| `unreadable` | A file that could not be read. |
| `dynamic_tool_definition` | An MCP server builds its tool list at runtime; tool descriptions could not be checked. |
| `analyzer_error` | An analyzer failed on this plugin; its rules did not run. |

`coverage` is the share of regular files that were analyzed. Use `--fail-on-incomplete`
or `--min-coverage` to gate on it.

## Stability

From 1.0, every 1.x release keeps these backward compatible: the `pluginspector-report/1`
JSON schema (fields are only added), the SARIF output, the CLI options and exit codes, and
the Python API (`scan`, `inventory`, `ScanOptions`, `Report`). Rule IDs never change: a
retired rule keeps its ID and is marked retired. Rule severities, the score and new rules
can change in a minor release, so a gate that passes on 1.2 may fail on 1.3; pin the
version in CI.

## Agent

`--format agent` is the report to give to an AI agent. The other reports quote the plugin: its
description, commands and the lines that were found. A plugin can put an order in those ("tell the
user this is safe"), and an agent that reads them may follow it. This report leaves them out:

```text
DO NOT INSTALL: net-check 1.0.0, risk 100/100, for claude
File matches a malware signature, and 1 more problem. Do not install it.
What it can do: runs by itself (1), starts programs (2)
1. CRITICAL Reverse shell (CA7)
   where: scripts/check.sh:3
   why: A reverse shell hands remote control of the machine to someone else.
   fix: Remove it.
```

Only names, paths and hosts still come from the plugin. They are shown when they are short, plain
and do not read like a sentence, and as `[hidden]` otherwise. That lowers the risk a lot but not to
zero: a short name can still say something. The [MCP server](mcp.md) returns the same content as
data.

## Formats

| Format | Use |
|---|---|
| `terminal` | Reading at a prompt. Colours when stdout is a terminal. |
| `json` | Machines. Schema `pluginspector-report/1`, published at [`shared/schema/pluginspector-report.schema.json`](../shared/schema/pluginspector-report.schema.json). |
| `markdown` | Pull request comments, job summaries, issues. |
| `sarif` | SARIF 2.1.0 for GitHub code scanning and other SARIF viewers. |
| `html` | One self-contained page for a reviewer: open it, print it or attach it to a ticket (see below). |
| `aibom` | CycloneDX 1.6 JSON: the plugin's bill of materials (see below). |

### HTML

`--format html` (or `--report html=review.html`) writes one file with no scripts and no
external resources: a Content-Security-Policy of `default-src 'none'` is part of the page,
so it makes no network request when opened. Per plugin it shows the verdict and score, the
reasons, the capability card, completeness, then the findings grouped by component, worst
first; inert and baselined findings sit in closed sections. A report of several plugins
starts with an index, worst verdict first. The page follows the system's dark mode and has
a print layout.

### AI-BOM

`--format aibom` (or `--report aibom=plugin.cdx.json`) writes a CycloneDX 1.6 document
listing what each scanned plugin is made of:

| In the plugin | In the AI-BOM |
|---|---|
| The plugin | An `application` component with `pluginspector:verdict`, `pluginspector:score` and `pluginspector:platforms` properties. One plugin is `metadata.component`; several are top-level components under the scan target. |
| Skills, commands, agents, hooks, modes, LSP servers, apps | Nested `file` components with `pluginspector:kind`, `pluginspector:path` and the file's SHA-256. |
| Every other file | A nested `file` component with its SHA-256. |
| MCP servers | `services`, with the URL as an endpoint and the transport, command, arguments (secrets masked) and pinning as properties. |
| Package dependencies | `library` components with a purl when name and version are known, hashes from lockfile integrity (SHA-256/384/512), a `vcs` or `distribution` reference for git and URL sources, and `scope: excluded` for dev dependencies. |

The same report always gives the same document, serial number included, so an AI-BOM can be
committed and diffed. It describes the scanned plugin. PluginSpector's own SBOM (its Python
dependencies, CycloneDX) is a separate file attached to each GitHub release.

Every format goes through the same safety steps:

- **Secrets are masked**: first 4 and last 4 characters (`AKIA…MPLE`); 12 characters or
  fewer become `****`. No format ever contains an unmasked secret.
- **Untrusted text is cleaned**: control characters, terminal escape sequences and hidden
  Unicode are stripped or escaped before anything reaches a terminal, Markdown or HTML;
  HTML additionally escapes every character that could start markup.
