# PluginSpector report

Target: <root> · PluginSpector <version>

## claude-basic 1.0.0

**Verdict: SAFE** · score 11/100 · targets: claude

### What it can do

- Runs automatically: SessionStart hook: ${CLAUDE_PLUGIN_ROOT}/scripts/start.sh; MCP server local at startup
- Launches processes: ${CLAUDE_PLUGIN_ROOT}/scripts/start.sh; node ${CLAUDE_PLUGIN_ROOT}/server.js
- Model-visible prose: command: 1, skill: 1

### Findings

| Severity | Rule | Where | What |
|---|---|---|---|
| LOW | HK1 | hooks/hooks.json | Hook runs on an automatic event (SessionStart, UserPromptSubmit, Stop): runs on SessionStart |
| LOW | HK11 | hooks/hooks.json | No timeout or a very long one: no timeout |
