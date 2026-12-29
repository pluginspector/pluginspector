# ✅ PluginSpector: check passed

## ✅ claude-basic 1.0.0: SAFE

**Nothing dangerous found.**

**What it can do**

- Runs by itself: SessionStart hook: ${CLAUDE_PLUGIN_ROOT}/scripts/start.sh; MCP server local at startup
- Also starts: node ${CLAUDE_PLUGIN_ROOT}/server.js

<details><summary>1 minor point</summary>

| Severity | Rule | Where | What |
|---|---|---|---|
| LOW | [HK1](https://github.com/pluginspector/pluginspector/blob/main/docs/rules/HK1.md) | hooks/hooks.json | Hook runs on an automatic event (SessionStart, UserPromptSubmit, Stop): runs on SessionStart |

</details>

<sub>Risk 11/100, judged for claude.</sub>

<sub>PluginSpector <version> · target: <root> · nothing was run</sub>
