# PluginSpector GitHub Action

Scans an AI agent plugin with [PluginSpector](https://github.com/pluginspector/pluginspector),
writes the Markdown report to the job summary, uploads SARIF to code scanning and keeps one
comment on the pull request up to date. The scan's exit code decides the step: 0 pass, 1 gate
failed (verdict DO NOT INSTALL, an active CRITICAL, or `fail-on`), 2 the scan could not run.
A failed upload or comment (for example a read-only token on a fork PR) is a warning only.

```yaml
permissions:
  contents: read
jobs:
  pluginspector:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # SARIF upload
      pull-requests: write     # PR comment
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: pluginspector/pluginspector/ts/packages/action@v1.1.0
        with:
          platform: claude,codex
          fail-on: high
```

PluginSpector runs through `npx --yes pluginspector@<version>` (the launcher verifies the
release binary's SHA-256), so the runner needs Node.js; GitHub-hosted Linux and macOS runners
have it. On Windows runners, or to use a build you already have, set `binary:` to the path of a
`pluginspector` executable.

| Input | Default | Meaning |
|---|---|---|
| `target` | `.` | What to scan. |
| `platform` | detected | Clients, comma-separated. |
| `fail-on` | `high` | `low`, `medium`, `high`, `critical` or `none`. |
| `fail-on-incomplete` | `false` | Fail when part of the plugin could not be analyzed. |
| `baseline` | | Baseline file of accepted findings. |
| `previous` | | The approved version (JSON report or target): adds the update-risk rules. |
| `args` | | More `scan` options, space-separated. |
| `version` | the action's | PluginSpector version for `npx`. |
| `binary` | | A `pluginspector` executable to use instead of `npx`. |
| `sarif` | `pluginspector.sarif` | SARIF output path. |
| `upload-sarif` | `true` | Upload SARIF to code scanning. |
| `comment` | `true` | Comment on the pull request. |
| `token` | `github.token` | Token for upload and comment. |

Outputs: `verdict`, `score`, `exit-code`, `sarif`, `report` (the JSON report path; the
Markdown report is `pluginspector.md`).
