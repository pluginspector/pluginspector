# PluginSpector plugin

PluginSpector packaged as a plugin for Claude Code, Bob, Codex, Copilot CLI and Gemini CLI. It
adds:

- the `pluginspector` MCP server (`npx -y pluginspector@0.3.0 mcp`), with the tools
  `scan_plugin`, `inventory` and `explain_rule` (see [docs/mcp.md](../docs/mcp.md));
- the `plugin-inspector` skill, which tells the agent to scan a plugin before installing it and
  to show you the verdict and what the plugin can do;
- the `/inspect-plugin <target>` command.

The MCP server runs through `npx`, so Node.js must be installed. It needs no account and sends
nothing anywhere: the scan is offline.

## Install

The plugin lives in the `plugin/` folder of the
[PluginSpector repository](https://github.com/pluginspector/pluginspector). Install that folder
the way your client installs a local plugin, for example:

- Claude Code: `claude --plugin-dir ./plugin`, or add it to a local marketplace.
- Gemini CLI: `gemini extensions install ./plugin`.
- Bob, Codex, Copilot CLI: install `./plugin` as a local plugin (they read `plugin.json`).

PluginSpector scans this plugin in its own CI for all five clients and requires a SAFE verdict.
