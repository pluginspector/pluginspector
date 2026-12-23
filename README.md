<p align="center"><img src="docs/assets/pluginspector-icon.svg" width="112" alt=""></p>

# PluginSpector

A security scanner for AI agent **plugins** (Claude Code, Bob, Codex, GitHub Copilot CLI, Gemini CLI). It answers one question before a plugin is installed or published: *is this plugin safe to install, and what will it be able to do?* It looks at every part of a plugin (skills, hooks, MCP servers, commands, agents, modes, rules and marketplace metadata), works out what the client you name would actually load, and gives a verdict (SAFE / CAUTION / DO NOT INSTALL), a 0–100 score and a short capability card. It never runs the plugin.

PluginSpector is an independent community project. It is not affiliated with or endorsed by Anthropic, OpenAI, GitHub, Google or IBM.

Status: 0.4.0. See the [changelog](CHANGELOG.md).

## Install

Pick one; they all give you the same `pluginspector` command.

```sh
uvx pluginspector scan ./my-plugin          # run without installing (needs uv)
pipx install pluginspector                  # install the Python package (Python 3.12+)
brew install pluginspector/tap/pluginspector  # Homebrew (macOS, Linux)
npx pluginspector scan ./my-plugin          # Node 18+: fetches a verified standalone binary
docker run --rm --read-only --network none -v "$PWD/my-plugin:/scan:ro" \
  ghcr.io/pluginspector/pluginspector:0.4.0 scan /scan   # signed image, non-root
```

Standalone binaries for Linux (x64, arm64) and Windows (x64) are attached to every
[GitHub release](https://github.com/pluginspector/pluginspector/releases), each with a
`.sha256` file and a Sigstore bundle. They need no Python or Node. On macOS, use Homebrew,
`uvx`, `pipx` or `npx` (which runs the Python package through `uvx`).

## Quick start

Scan a plugin folder for the clients you use:

```sh
uvx pluginspector scan ./my-plugin --platform claude,bob
```

The target can also be an archive (`.zip`, `.vsix`, `.tar`, `.tar.gz`), a git URL (`https://github.com/owner/repo#ref`), a marketplace repository, which scans every plugin it lists, a published package (`npm:<name>`, `pypi:<name>`) or an MCP Registry entry (`registry:<owner>/<name>`, or a snapshot file).

Check the plugin's dependencies for known vulnerabilities (OSV), or analyze their code in an isolated process. Both are off by default: a plain scan makes no network requests.

```sh
uvx pluginspector scan ./my-plugin --online                 # look dependencies up in OSV.dev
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

Use it from CI ([GitHub Action](ts/packages/action/README.md), GitLab, pre-commit), from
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

## Documentation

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
