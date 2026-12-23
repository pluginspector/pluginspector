# PluginSpector for VS Code

Checks the AI agent plugin you are working on (Claude Code, Bob, Codex, Copilot CLI, Gemini
CLI) with [PluginSpector](https://github.com/pluginspector/pluginspector), without leaving the
editor:

- **PluginSpector: Scan this plugin** (Command Palette, or click the status bar item) scans the
  workspace folder.
- Findings appear in the **Problems** panel, on the line they are about.
- `hooks.json`, `mcp.json` and `.mcp.json` show a lens with their finding count.
- The status bar shows the verdict and score: `SAFE`, `CAUTION` or `DO NOT INSTALL`.

The extension runs the `pluginspector` command on your machine. Nothing is sent anywhere: the
scan is offline, and the extension never turns on PluginSpector's optional LLM review.

## Requirements

Install PluginSpector: `pipx install pluginspector` (or `uv tool install pluginspector`), or
download the standalone binary from the
[releases](https://github.com/pluginspector/pluginspector/releases). If it is not on `PATH`,
set `pluginspector.path`.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `pluginspector.path` | `pluginspector` | The executable to run. |
| `pluginspector.platforms` | empty (detected) | Clients to judge the plugin for, e.g. `claude,codex`. |
| `pluginspector.scanOnSave` | `false` | Scan again when a hooks, MCP, manifest or `SKILL.md` file is saved. |

PluginSpector is an independent open-source project, not affiliated with or endorsed by
Anthropic, OpenAI, GitHub, Google or IBM.
