# PluginSpector GitHub Action

Scans an AI agent plugin with [PluginSpector](https://github.com/pluginspector/pluginspector),
writes the Markdown report to the job summary, uploads SARIF to code scanning and keeps one
comment on the pull request up to date. The scan's exit code decides the step: 0 pass, 1 gate
failed (verdict DO NOT INSTALL, an active CRITICAL, or `fail-on`), 2 the scan could not run.
A failed upload or comment (for example a read-only token on a fork PR) is a warning only.

**Pull requests from forks.** Nothing in the pull request decides about its own scan: the
`baseline` and `previous` files are read from the base branch, and a copy that only the pull
request has is ignored. Their token cannot comment; the two workflows in the
[marketplace intake recipe](../../../examples/marketplace-intake/README.md) post the report
safely (`comment-from`). A `--baseline` in `args` and a `binary` inside the checkout are used
as they are, so do not point them at files a pull request can change.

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
      - uses: pluginspector/pluginspector/ts/packages/action@v1.2.0
        with:
          platform: claude,codex
          fail-on: high
```

The step installs `pluginspector@<version>` from npm in an empty temporary folder (the
launcher verifies the release binary's SHA-256), so the runner needs npm; GitHub-hosted Linux and macOS runners
have it. On Windows runners, or to use a build you already have, set `binary:` to the path of a
`pluginspector` executable.

| Input | Default | Meaning |
|---|---|---|
| `target` | `.` | What to scan. |
| `platform` | detected | Clients, comma-separated. |
| `fail-on` | `high` | `low`, `medium`, `high`, `critical` or `none`. |
| `fail-on-incomplete` | `false` | Fail when part of the plugin could not be analyzed. |
| `baseline` | | Baseline file of accepted findings (forks: the base branch's). |
| `previous` | | The approved version (JSON report or target): adds the update-risk rules (forks: the base branch's report file). |
| `args` | | More `scan` options, space-separated. |
| `version` | the action's | PluginSpector version to install from npm. |
| `binary` | | A `pluginspector` executable to use instead of the npm package. |
| `sarif` | `pluginspector.sarif` | SARIF output path. |
| `upload-sarif` | `true` | Upload SARIF to code scanning. |
| `comment` | `true` | Comment on the pull request. |
| `comment-from` | | Scan nothing; post this saved Markdown report (in a `workflow_run` workflow). |
| `token` | `github.token` | Token for upload and comment. |

Outputs: `verdict`, `score`, `exit-code`, `sarif`, `report` (the JSON report path; the
Markdown report is `pluginspector.md`).
