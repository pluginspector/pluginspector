# Getting started

## Install

Any one of these gives you the `pluginspector` command:

| How | Command | Needs |
|---|---|---|
| Run without installing | `uvx pluginspector …` | [uv](https://docs.astral.sh/uv/) |
| Install the Python package | `pipx install pluginspector` | Python 3.12+ |
| Run through npm | `npx pluginspector …` | Node 18+ |
| Standalone binary | download from the [releases page](https://github.com/pluginspector/pluginspector/releases) | nothing |

The npm package is a small launcher. On first run it downloads the standalone binary for
your platform from the matching GitHub release, checks its SHA-256, caches it under
`~/.cache/pluginspector/<version>/` and runs it. Where no binary exists for your platform,
it runs the Python package through `uvx` instead. Set `PLUGINSPECTOR_BINARY` to use a
binary you already have (air-gapped machines).

Binaries exist for Linux (x64, arm64) and Windows (x64); on macOS, use `uvx` or `pipx`.
Each comes with a `.sha256` file and a Sigstore bundle. To check a download by hand:

```sh
sha256sum -c pluginspector-0.2.0-linux-x64.sha256
gh attestation verify pluginspector-0.2.0-linux-x64 --repo pluginspector/pluginspector
```

## Scan a plugin

Point it at a plugin folder and name the clients you use:

```sh
pluginspector scan ./my-plugin --platform claude,bob
```

The target can be:

- a folder (`./my-plugin`), or a single manifest or config file;
- an archive: `.zip`, `.vsix`, `.tar`, `.tar.gz`;
- a git URL, optionally with a ref: `https://github.com/owner/repo#v1.2.0`;
- a marketplace repository, which scans every plugin it lists. Plugins whose source is
  another repository are listed, not fetched, unless you add `--follow-sources`.

Without `--platform`, PluginSpector works out the clients from the manifests the plugin
ships (`.claude-plugin/plugin.json` means Claude Code, `gemini-extension.json` means Gemini
CLI, and so on), and falls back to the portable format when it finds none. Name the
clients you actually use: a client that reads Claude plugins too (Bob does) is only
checked when you ask for it.

Nothing in the target is executed: code is parsed, never imported or run. The only
external program PluginSpector starts is `git`, to clone a URL target.

## Read the result

```text
my-plugin 1.0.0  (targets: claude, bob)  Verdict: CAUTION (score 34)
  runs automatically: SessionStart hook: ${CLAUDE_PLUGIN_ROOT}/scripts/setup.sh
  launches processes: ${CLAUDE_PLUGIN_ROOT}/scripts/setup.sh; npx some-server
  network: api.example.invalid
  reads credentials: none
  ...
  hook:hooks/hooks.json#0
    [HIGH] HK4  Hook auto-approves tool calls  (hooks/hooks.json)
```

- **Verdict**: SAFE, CAUTION or DO NOT INSTALL, from a 0–100 score. Any active CRITICAL
  finding means DO NOT INSTALL whatever the score.
- **Capability card**: what the plugin can do if you install it: what runs without
  asking, which processes it launches, which hosts it talks to, which credentials it
  reads, what it writes outside the project, how much text it puts in front of the model,
  and which sources are unpinned.
- **Findings**, grouped by component, each with a rule ID. Look any rule up:

  ```sh
  pluginspector rules explain HK4
  ```

[Reports and scoring](reports.md) explains the score, inert findings and scan
completeness in detail.

## Only the capability card

```sh
pluginspector card ./my-plugin
```

## Check what is already installed

```sh
pluginspector inventory
pluginspector inventory --client claude,codex --project .
```

`inventory` finds the plugins each client has installed on this machine (the locations
are listed per client in [Clients](clients/README.md)) and scans each one. `--project`
also checks project-level configuration in that directory.

## Save reports

```sh
pluginspector scan ./my-plugin --format json --output report.json
pluginspector scan ./my-plugin --report markdown=report.md --report sarif=report.sarif
```

`--format`/`--output` choose the main output; each `--report FMT=PATH` writes one more.

## Next

- [Run it in CI](ci.md) to gate a plugin repository or a marketplace.
- [Limits and threat model](limitations.md): what a clean result does and does not mean.
