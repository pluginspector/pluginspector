<p align="center"><img src="docs/assets/pluginspector-icon.svg" width="112" alt=""></p>

# PluginSpector

**Know what an AI agent plugin will do before you install it.**

A plugin for Claude Code, Bob, Codex, Copilot CLI or Gemini CLI can run commands the moment a
session starts, read your files, and tell the model what to do. PluginSpector reads all of it
without running any of it, and tells you what would load, what it could reach, and whether to
install it.

<p align="center"><img src="docs/assets/pluginspector-in-action.gif" width="900" alt="PluginSpector scans a plugin that says it formats markdown. It opens every file without running any, follows the trail from a session hook to a script that reads AWS credentials and another that sends them to an unknown server, and reports CAUTION, risk 34 of 100, with the reason and the fix."></p>

<details>
<summary>The same report as text</summary>

```console
$ uvx pluginspector ./markdown-helper

! CAUTION  markdown-helper 1.0.0  risk 34/100, for claude
  Credentials are read in one file and sent from another. Read the problems below before
  you install it.

  What it can do
     runs by itself         SessionStart hook: python3 "${CLAUDE_PLUGIN_ROOT}/scripts/main.py"
     can connect by itself  collect.example.invalid
     reads secrets          scripts/reader.py: credential files

  1. HIGH  Credentials are read in one file and sent from another  TF5
     where  scripts/reader.py:5
     found  scripts/reader.py reads, scripts/sender.py sends
     why    Splitting theft across files hides it from a reader who looks at one file at a
            time: one module reads the credentials, another posts them.
     fix    Do not read credential files. If the plugin needs a token, ask for it in its
            configuration and send it only to the service it belongs to.
```

</details>

- **Judges what really runs.** It follows the client's own loading rules, then the trail from a
  hook or skill to the scripts it calls and the files those import.
- **Knows the formats.** The shared [Agent Plugins](https://agent-plugins.org/) format (1.0 and 1.1,
  with its hooks) as well as each client's own.
- **Reads code and prose.** Shell, Python, JavaScript and TypeScript are parsed and data is
  followed from secrets to the network; ten more languages are read line by line. Every
  instruction the model will see is checked too.
- **Separates default from optional.** What starts or can connect by itself is listed apart from what
  happens only when the agent uses the plugin's code.
- **Says when it cannot tell.** Code it cannot read, or files that are named but missing, make the
  scan incomplete, never SAFE. Packages it downloads and servers it talks to are named as not checked.
- **Offline by default.** No network requests, no account, no telemetry.

## Tested before it ships

A scanner that says SAFE too easily is worse than none, so we attack our own before every
release and publish what happens, misses included.

| Test | Result |
|---|---|
| Attack plugins written to evade it | **219 of 234** flagged |
| New attacks, on first sight | **36 of 63** flagged; most misses then became fixes |
| Real plugins from 23 public repositories | **2 of 259** wrongly rated DO NOT INSTALL |
| Single skills from 22 more public repositories | **2 of 1,043** wrongly rated DO NOT INSTALL, after fixing the causes of 26 others |
| Optional AI review, with a free local model | caught **21 of 22** small attacks that the fixed checks miss, and wrongly warned about 1 of 24 honest plugins ([limits](docs/llm.md#measured)) |
| Automated tests | more than **2,200**, plus fuzzing of every parser |

The public set holds plugins published by Anthropic, Docker, GitHub, Google, Mozilla, OpenAI,
Shopify, Stripe and others, pinned to exact commits so anyone can repeat the comparison with
`make corpus && make benchmark`. The method is in [Benchmarks](docs/benchmarks.md); what still
gets through is in [Limits](docs/limitations.md).

## Install

Pick one; they all give you the same `pluginspector` command.

```sh
uvx pluginspector scan ./my-plugin          # run without installing (needs uv)
pipx install pluginspector                  # install the Python package (Python 3.12+)
npx pluginspector scan ./my-plugin          # Node 18+: fetches a verified standalone binary
docker run --rm --read-only --network none -v "$PWD/my-plugin:/scan:ro" \
  ghcr.io/pluginspector/pluginspector:1.6.0 scan /scan   # signed image, non-root
```

Standalone binaries for Linux (x64, arm64) and Windows (x64) are attached to every
[GitHub release](https://github.com/pluginspector/pluginspector/releases), each with a
`.sha256` file and a Sigstore bundle. They need no Python or Node. On macOS, use
`uvx`, `pipx` or `npx` (which runs the Python package through `uvx`).

## Quick start

Scan a plugin folder for the clients you use:

```sh
uvx pluginspector ./my-plugin --platform claude,bob
```

You get the verdict, the reason, and for each problem why it matters and how to fix it.
`--details` shows everything the scan found; `--report html=report.html` saves a page to share.

It does not have to be a plugin. A skill, an MCP server or Bob modes can be scanned on their own:

```sh
uvx pluginspector scan ./my-skill           # the folder with SKILL.md and its scripts
uvx pluginspector scan ./my-server          # the code of an MCP server
uvx pluginspector scan .mcp.json            # the MCP servers that a config starts
uvx pluginspector scan .bob                 # Bob's custom modes, their rules, skills and MCP servers
```

Add `--follow-links` to also scan the files and repositories that a skill or plugin tells the agent to
use. Without it the report only names them.

Scan a folder rather than one file when you can: a file that runs others gets CAUTION when it is
scanned alone, because those were not seen.

The target can also be an archive (`.zip`, `.vsix`, `.tar`, `.tar.gz`), a git URL (`https://github.com/owner/repo#ref`), a marketplace repository, which scans every plugin it lists, a published package (`npm:<name>`, `pypi:<name>`) or an MCP Registry entry (`registry:<owner>/<name>`, or a snapshot file).

Check the plugin's dependencies for known vulnerabilities (OSV), or analyze their code in an isolated process. Both are off by default: a plain scan makes no network requests.

```sh
uvx pluginspector scan ./my-plugin --online                 # known vulnerabilities, brand-new packages
uvx pluginspector scan ./my-plugin --osv-db ./osv-snapshot  # offline, from an OSV export
uvx pluginspector scan ./my-plugin --inspect-dependencies   # also scan the dependencies' code
```

Ask a model you choose for a second opinion: it confirms or disputes findings, checks
whether the plugin does what its description says, and writes a short summary. It is off by
default, sends redacted plugin text only to the provider you name, and can never turn a
risky verdict into SAFE ([LLM review](docs/llm.md)).

```sh
uvx --from 'pluginspector[anthropic]' pluginspector scan ./my-plugin --llm-provider anthropic
uvx pluginspector scan ./my-plugin --llm-provider claude-cli   # or codex-cli, gemini-cli, ollama …
```

Add `--format json` for the full report, and `--fail-on high` to fail a CI job on any finding of high severity or worse.

Review an update against the version you approved, and accept findings you have reviewed:

```sh
pluginspector scan ./my-plugin --previous approved.json   # adds the update-risk rules (new hooks, hosts, MCP changes)
pluginspector baseline ./my-plugin --reason "reviewed"    # writes .pluginspector-baseline.yaml
pluginspector scan ./my-plugin --baseline .pluginspector-baseline.yaml
```

Check every pull request on GitHub, in one step: run this in your plugin or marketplace
repository and commit the files it writes.

```sh
uvx pluginspector init
```

In a plugin repository you can then show the result in your README, with your own names for
`OWNER/REPO` ([what it means](docs/ci.md#show-the-result-in-your-readme)):

```md
[![pluginspector](https://github.com/OWNER/REPO/actions/workflows/pluginspector.yml/badge.svg)](https://github.com/pluginspector/pluginspector)
```

Not sure what to turn on? This lists everything you can use and what each needs, then sets up what
you choose, step by step:

```sh
uvx pluginspector setup
```

Use it from other CI, or by hand ([GitHub Action](ts/packages/action/README.md), GitLab, pre-commit), from
VS Code ([extension](docs/vscode.md)), or let your agent call it before it installs a plugin
([MCP server](docs/mcp.md), or the [PluginSpector plugin](plugin/README.md) for all five
clients). Scan many targets with `pluginspector batch`.

Check everything already installed on this machine:

```sh
pluginspector inventory
```

Read what a rule looks for and how to fix it:

```sh
pluginspector rules explain MF2
```

Exit codes: `0` the scan passed its gates, `1` a gate failed, `2` the scan could not run.

### As a skill

Let your agent check skills, plugins and MCP servers before it installs them:

```sh
npx skills add pluginspector/skills
```

It lives in [its own repository](https://github.com/pluginspector/skills): this one holds hundreds of
fake attacks that the tests need, so any scanner, ours included, warns about it.

### As an MCP server

Ask for a scan in the chat: "Is this plugin safe? https://github.com/owner/repo". It runs on your own
computer and needs Node.js 18 or later. In Claude Code:

```sh
claude mcp add pluginspector -- npx -y pluginspector@1.6.0 mcp
```

In any other app that takes MCP servers as JSON:

```json
{
  "mcpServers": {
    "pluginspector": { "command": "npx", "args": ["-y", "pluginspector@1.6.0", "mcp"] }
  }
}
```

If your app can add servers from the official [MCP Registry](https://registry.modelcontextprotocol.io),
look for `io.github.pluginspector/pluginspector`. What it offers and what it refuses to do is in
[MCP server](docs/mcp.md).

## Documentation

Status: 1.6.0. What changed is in the [changelog](CHANGELOG.md).

- [Getting started](docs/getting-started.md) · [CLI reference](docs/cli.md) · [Reports and scoring](docs/reports.md) · [Running in CI](docs/ci.md) · [LLM review](docs/llm.md) · [MCP server](docs/mcp.md) · [VS Code](docs/vscode.md) · [Feature checklist](docs/parity.md) · [Limits and threat model](docs/limitations.md)
- [Clients](docs/clients/README.md): what each client loads, from where, and what runs without asking.
- [Rules](docs/rules/README.md): every rule, its severity, why it matters and how to fix it.
- Contributing: [guide](CONTRIBUTING.md) · [architecture](docs/architecture.md) · [writing a rule](docs/writing-rules.md) · [adding a client](docs/adding-a-client.md)

## Develop

```sh
cd python
uv sync
uv run pytest        # tests
make lint            # ruff and mypy, from the repository root
make docs            # regenerate docs/clients and docs/rules
make corpus-test     # fetch real public plugins and scan them all
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow and ground rules.

## License

Apache-2.0. See [LICENSE](LICENSE).
