# PluginSpector

A security scanner for AI agent plugins: Claude Code, Bob, Codex, GitHub Copilot CLI,
Gemini CLI and the portable agent-plugins format. It reads a plugin without running it
and answers one question: *is this plugin safe to install, and what will it be able to do?*

It checks every part of a plugin (skills, hooks, MCP servers and their tool definitions,
commands, agents, modes, rules, manifests and marketplace metadata), works out what each
client you name would actually load and start, and gives a verdict (SAFE / CAUTION /
DO NOT INSTALL), a 0–100 score and a capability card.

```sh
uvx pluginspector scan ./my-plugin --platform claude,bob
pipx install pluginspector
pluginspector scan https://github.com/owner/repo --format sarif --output report.sarif
pluginspector inventory          # everything already installed on this machine
pluginspector rules explain HK2
```

Exit codes: `0` passed, `1` a gate failed (DO NOT INSTALL, an active CRITICAL finding, or
`--fail-on`), `2` the scan could not run.

- Documentation: https://github.com/pluginspector/pluginspector/tree/main/docs
- Rules: https://github.com/pluginspector/pluginspector/tree/main/docs/rules
- Changelog: https://github.com/pluginspector/pluginspector/blob/main/CHANGELOG.md

PluginSpector is an independent community project, not affiliated with or endorsed by
Anthropic, OpenAI, GitHub, Google or IBM. Apache-2.0.
