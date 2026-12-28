# Running in CI

A plain `pluginspector scan` already fails (exit 1) on DO NOT INSTALL or any active
CRITICAL finding, and exits 2 if it cannot run. Add `--fail-on high` (or `medium`) to be
stricter, and `--fail-on-incomplete` if a partial scan should fail too.

Pin the version you run, so a new rule never fails a build by surprise:
`uvx pluginspector@1.3.1`.

## The quick way on GitHub

Run this in your plugin or marketplace repository, then commit the files it writes:

```sh
uvx pluginspector init                 # GitHub
uvx pluginspector init --ci gitlab     # GitLab
uvx pluginspector init --ci pre-commit # before each commit
```

`pluginspector setup` asks the same step by step, with the choices explained.

A plugin gets one workflow that scans it on every pull request. A marketplace gets the
[intake recipe](../examples/marketplace-intake/README.md), which scans every submission against
the plugins you approved. The rest of this page is for setting it up by hand, or elsewhere.

### Show the result in your README

The workflow also runs on `main`, so GitHub has a badge for it. Put this in the README of your
plugin, with your own names for `OWNER/REPO`:

```md
[![pluginspector](https://github.com/OWNER/REPO/actions/workflows/pluginspector.yml/badge.svg)](https://github.com/pluginspector/pluginspector)
```

It is the result of the last check on your main branch, and turns to "failing" when that check
fails. "Passing" means that the scan found nothing at or above your `fail-on` level. It does not
promise that the plugin is safe, so please do not write that next to it. If your main branch has
another name, change `main` in `.github/workflows/pluginspector.yml` first.

## GitHub Action

The repository ships a JavaScript action that runs the scan, writes the Markdown report to the
job summary, uploads SARIF to code scanning and keeps one comment on the pull request up to
date:

```yaml
jobs:
  pluginspector:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # SARIF upload
      pull-requests: write # PR comment
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: pluginspector/pluginspector/ts/packages/action@v1.3.1
        with:
          platform: claude,codex
          fail-on: high
          # baseline: .pluginspector-baseline.yaml
          # previous: approved/my-plugin.json
```

The scan's exit code decides the step; a failed upload or comment (a read-only token on a fork
PR) is only a warning. On a pull request from a fork, `baseline` and `previous` are read from
the base branch, so nobody can accept their own findings. To comment on those pull requests
too, use the two workflows of the [intake recipe](../examples/marketplace-intake/README.md).
Inputs, outputs and Windows notes:
[`ts/packages/action/README.md`](../ts/packages/action/README.md).

## GitHub Actions without the Action

Scan the plugin in the repository, upload SARIF to code scanning, and put the Markdown
report in the job summary:

```yaml
name: pluginspector
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # upload SARIF to code scanning
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@v6
      - name: Scan
        run: >
          uvx pluginspector@1.3.1 scan . --platform claude,codex
          --fail-on high
          --report sarif=pluginspector.sarif
          --report markdown=pluginspector.md
      - name: Job summary
        if: always()
        run: cat pluginspector.md >> "$GITHUB_STEP_SUMMARY"
      - name: Upload to code scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: pluginspector.sarif
          category: pluginspector
```

Pin actions by commit SHA if your organization requires it.

Without Python on the runner, download the Linux binary from the release, or use
the npm launcher from **outside** the scanned folder
(`cd "$RUNNER_TEMP" && npx pluginspector@1.3.1 scan "$GITHUB_WORKSPACE"`). `npx` obeys the
`.npmrc` and `node_modules` of the folder it starts in, so inside an untrusted plugin the
plugin would choose which scanner runs.

## Any CI with containers

Every runner that can start a container can use the image, with no Python or Node on the
runner:

```sh
docker run --rm --read-only --network none --tmpfs /tmp \
  -v "$PWD:/scan:ro" -v "$PWD/reports:/out" \
  ghcr.io/pluginspector/pluginspector:1.3.1 \
  scan /scan --fail-on high --report sarif=/out/pluginspector.sarif
```

The exit code is the gate (see the [CLI reference](cli.md)). The image runs as uid 10001;
for `/out` to be writable on a Linux runner, add `--user "$(id -u):$(id -g)"`. In GitLab CI, set
`image: ghcr.io/pluginspector/pluginspector:1.3.1` with `entrypoint: [""]` and run
`pluginspector scan .`.

## GitLab CI

Include the template; it installs the pinned PluginSpector, scans the repository and keeps the
Markdown, JSON and SARIF reports as job artifacts:

```yaml
include:
  - remote: https://raw.githubusercontent.com/pluginspector/pluginspector/v1.3.1/ci/gitlab/pluginspector.gitlab-ci.yml

pluginspector:
  variables:
    PLUGINSPECTOR_TARGET: "."
    PLUGINSPECTOR_ARGS: "--platform claude,codex --fail-on high"
```

The template is [`ci/gitlab/pluginspector.gitlab-ci.yml`](../ci/gitlab/pluginspector.gitlab-ci.yml).

## pre-commit

```yaml
repos:
  - repo: https://github.com/pluginspector/pluginspector
    rev: v1.3.1
    hooks:
      - id: pluginspector
        args: [".", "--platform", "claude,codex", "--fail-on", "high"]
```

The hook runs `pluginspector scan` on the whole repository at every commit (it does not take
the staged file names). pre-commit installs it from the repository's root `pyproject.toml`, a
shim that depends on the released `pluginspector` of the same version.

## Travis CI

```yaml
language: python
python: "3.12"
install: pip install pluginspector==1.3.1
script: pluginspector scan . --fail-on high --report markdown=pluginspector.md
```

PluginSpector's own repository runs its tests on GitHub Actions; its
[`.travis.yml`](../.travis.yml) is an optional mirror of the same checks.

## Gating a marketplace

Scan the marketplace repository and every plugin it lists, including those hosted in
other repositories:

```sh
pluginspector scan . --follow-sources --max-plugins 500 --fail-on high \
  --report json=marketplace-report.json
```

The exit code covers every plugin. The JSON report has one entry per plugin; filter it
with `jq` to list the failing ones:

```sh
jq -r '.plugins[] | select(.risk_assessment.verdict != "SAFE")
       | "\(.risk_assessment.verdict)\t\(.risk_assessment.score)\t\(.plugin.name)"' \
  marketplace-report.json
```

## Before publishing a plugin

Run the scan for every client you publish to, and fix or explain each finding. A rule
page (`pluginspector rules explain <ID>`) says how to fix what it flags. If you believe a
finding is wrong, [open a false-positive issue](https://github.com/pluginspector/pluginspector/issues/new?template=false_positive.yml)
with a minimal plugin that reproduces it.

## Marketplace intake

To gate every plugin pull request to a marketplace (scan, compare with the approved version,
accept reviewed findings in a baseline), follow the
[marketplace intake recipe](../examples/marketplace-intake/README.md).
