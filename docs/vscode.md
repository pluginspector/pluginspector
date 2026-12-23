# VS Code extension

`ts/packages/vscode` is a VS Code extension for plugin authors. It runs the `pluginspector`
CLI installed on your machine (offline; it never turns on the LLM review) on the workspace
folder and shows:

- every finding in the Problems panel, on its line;
- a lens with the finding count at the top of `hooks.json`, `mcp.json` and `.mcp.json`;
- the verdict and score in the status bar (click it to scan again).

Command: **PluginSpector: Scan this plugin**. Settings: `pluginspector.path` (default
`pluginspector`), `pluginspector.platforms` (e.g. `claude,codex`; empty means detected),
`pluginspector.scanOnSave` (default off).

Build and package it locally (packaging needs Node.js 22 or later):

```sh
cd ts
npm ci
npm run build -w pluginspector-vscode
npm run package -w pluginspector-vscode   # writes pluginspector-vscode-<version>.vsix
code --install-extension ts/packages/vscode/pluginspector-vscode-*.vsix
```

Publishing to the VS Code Marketplace and Open VSX is a maintainer step (see
[RELEASING.md](../RELEASING.md)).
