# PluginSpector documentation

PluginSpector reads an AI agent plugin without running it and tells you what it can do on
your machine and whether it is safe to install.

## Using it

- [Getting started](getting-started.md): install, scan your first plugin, read the result.
- [CLI reference](cli.md): every command, option and exit code.
- [Reports and scoring](reports.md): verdicts, the score, the capability card, inert
  findings, scan completeness and the JSON, Markdown and SARIF formats.
- [Running in CI](ci.md): GitHub Actions with code scanning, GitLab CI, Travis CI, and
  gating a plugin repository or a marketplace.
- [VS Code extension](vscode.md): findings in the Problems panel while you write a plugin.
- [MCP server](mcp.md): let an agent call PluginSpector before it installs a plugin.
- [LLM review](llm.md): the optional second opinion from a model you choose, what it
  sends and what it can change.
- [Feature checklist](parity.md): every capability, and where it lives.
- [Benchmarks](benchmarks.md): detection rate, false-positive rate and scan time, measured
  for each release.
- [Limits and threat model](limitations.md): what a static scan can and cannot tell you.
- [Security response](security-response.md): how a vulnerability report is handled.

## Reference

- [Clients](clients/README.md): what each client loads, from where, and what runs
  without asking. Generated from `shared/profiles/`.
- [Rules](rules/README.md): every rule, its severity, why it matters and how to fix it.
  Generated from `shared/rules/catalog.yaml`.
- [Changelog](../CHANGELOG.md)

## Contributing

- [Contributing guide](../CONTRIBUTING.md): setup, workflow, ground rules.
- [Architecture](architecture.md): the scan pipeline, module by module.
- [Writing a rule](writing-rules.md): prose patterns, analyzer rules, fixtures, docs.
- [Adding a client](adding-a-client.md): a new agent client or plugin format.
- [Releasing](../RELEASING.md): one-time setup of every release channel.
- [Release checklist](release-checklist.md): the steps for v1.0 and every release after it.
- [Design spec](PLAN.md): the full design the implementation follows.
