# Getting started

## Install

Any one of these gives you the `pluginspector` command:

| How | Command | Needs |
|---|---|---|
| Run without installing | `uvx pluginspector …` | [uv](https://docs.astral.sh/uv/) |
| Install the Python package | `pipx install pluginspector` | Python 3.12+ |
| Run through npm | `npx pluginspector …` | Node 18+ |
| Standalone binary | download from the [releases page](https://github.com/pluginspector/pluginspector/releases) | nothing |
| Container image | `docker run … ghcr.io/pluginspector/pluginspector:1.5.0 …` | Docker or Podman |

The npm package is a small launcher. On first run it downloads the standalone binary for
your platform from the matching GitHub release, checks its SHA-256, caches it under
`~/.cache/pluginspector/<version>/` and runs it. Where no binary exists for your platform,
it runs the Python package through `uvx` instead. Set `PLUGINSPECTOR_BINARY` to use a
binary you already have (air-gapped machines).

Binaries exist for Linux (x64, arm64) and Windows (x64); on macOS, use `uvx` or `pipx`.
Each comes with a `.sha256` file and a Sigstore bundle. To check a download by hand:

```sh
sha256sum -c pluginspector-1.5.0-linux-x64.sha256
gh attestation verify pluginspector-1.5.0-linux-x64 --repo pluginspector/pluginspector
```

### Container image

The image (`linux/amd64` and `linux/arm64`) runs as a non-root user and needs no network and
no writable root. Mount the plugin read-only:

```sh
docker run --rm --read-only --network none --tmpfs /tmp \
  -v "$PWD/my-plugin:/scan:ro" ghcr.io/pluginspector/pluginspector:1.5.0 scan /scan
```

`--network none` is right for every static scan. Leave it out only for
`--inspect-dependencies`, `--online` or an LLM review, which need to reach a registry, OSV.dev
or your model. Reports written with `--report` need a writable mount, such as
`-v "$PWD/out:/out"` with `--report sarif=/out/report.sarif` (on Linux, add
`--user "$(id -u):$(id -g)"` so the container can write to it). Each image is signed with cosign
(keyless) and carries an SBOM and build provenance:

```sh
cosign verify ghcr.io/pluginspector/pluginspector:1.5.0 \
  --certificate-identity-regexp '^https://github.com/pluginspector/pluginspector/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Choose what to turn on

Everything works without setup. To see all you can use, what each needs and what is already there:

```sh
pluginspector setup --list
```

`pluginspector setup` then asks, step by step, and saves your choices as the defaults of your
scans. [Details](cli.md#setup).

## Scan a plugin

Point it at a plugin folder and name the clients you use (the word `scan` is optional):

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

  1 minor point: HK1

Check passed (exit 0). Add --fail-on high to be stricter.
```

- **First line**: the verdict, SAFE, CAUTION or DO NOT INSTALL, and a risk score out of 100.
  Any active CRITICAL finding means DO NOT INSTALL whatever the score.
- **Second line**: the main reason, and what to do about it.
- **What it can do** if you install it: what runs without asking, which programs it starts,
  which hosts it contacts, which credentials it reads, what it writes outside the project.
- **Problems**, worst first: where, what was found, why it matters and how to fix it.
- **Last line**: whether the check passed. It always agrees with the exit code.

Minor points are only counted. Add `--details` to see everything the scan found, one line
each, or `--report html=report.html` for a page you can share. Look any rule up by its ID:

```sh
pluginspector rules explain HK1
```

With several plugins, the ones that need a decision come first and the safe ones get one line.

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
