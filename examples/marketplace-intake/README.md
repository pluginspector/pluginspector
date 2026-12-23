# Marketplace intake with PluginSpector

A recipe for marketplace maintainers: every pull request that adds or changes a plugin is
scanned, compared with the version you approved last time, and blocked until a person has
looked at anything risky.

## The gate

```sh
pluginspector scan . --fail-on high --fail-on-incomplete \
  --previous approved/pluginspector.json --baseline .pluginspector-baseline.yaml
```

- `--fail-on high`: any active HIGH or CRITICAL finding fails the check (as does a DO NOT
  INSTALL verdict, always).
- `--fail-on-incomplete`: a plugin PluginSpector could not fully read fails too, so nothing
  slips through unreviewed.
- `--previous approved/pluginspector.json`: compares every plugin with the version you
  approved. A new hook, a new network host, a changed MCP server URL or command, grown
  capabilities, or changed content without a version bump are update-risk findings (UP1–UP5,
  CX5) and fail the gate at HIGH.
- `--baseline .pluginspector-baseline.yaml`: findings you reviewed and accepted, each with a
  reason (and optionally an expiry date).

Plugins with remote sources (git, GitHub, npm) are listed and checked for pinning; add
`--follow-sources` (and `--online` for npm sources) to clone and scan them too.

## Set it up

1. Copy [`workflow.yml`](workflow.yml) to `.github/workflows/pluginspector-intake.yml`.
2. Approve the current state once:

   ```sh
   mkdir -p approved
   pluginspector scan . --format json --output approved/pluginspector.json
   ```

   Read the report (`pluginspector scan .` prints it), then commit `approved/pluginspector.json`.
   Until this file exists, leave out the `previous:` input.

## When a pull request fails

1. Open the PR comment or the code scanning alerts: each finding names the plugin, file and
   line, and `pluginspector rules explain <ID>` says why it matters.
2. If the change is not acceptable, ask the author to fix it.
3. If it is acceptable, accept exactly those findings with a reason:

   ```sh
   pluginspector baseline . --previous approved/pluginspector.json \
     --reason "format-on-save: PostToolUse hook runs the repo's formatter; reviewed" \
     --output .pluginspector-baseline.yaml
   ```

   Review the file (delete any entry you did not mean to accept) and commit it to the PR.

## After merging

Refresh the approved report so the next update is compared with what you just accepted:

```sh
pluginspector scan . --format json --output approved/pluginspector.json
git add approved/pluginspector.json && git commit -m "Approve PluginSpector report"
```

Approving is a deliberate commit by a maintainer, never something the workflow does by
itself.

## Try it on the sample

[`sample/`](sample) holds a two-plugin marketplace before (`v1`) and after (`v2`) an update
in which `format-on-save` adds a PostToolUse hook:

```sh
pluginspector scan sample/v1 --fail-on high --fail-on-incomplete --format json --output /tmp/approved.json  # passes
pluginspector scan sample/v2 --fail-on high --fail-on-incomplete --previous /tmp/approved.json             # fails: UP1
```

PluginSpector's own test suite runs exactly these steps
(`python/tests/e2e/test_intake_recipe.py`).
