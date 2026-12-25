# MCP server

`pluginspector mcp` runs PluginSpector as an [MCP](https://modelcontextprotocol.io) server, so
an agent can check a plugin before it installs one. It needs the `mcp` extra
(`pipx install 'pluginspector[mcp]'`); the standalone binary and `npx pluginspector` include it.

```sh
pluginspector mcp                      # stdio (what agent clients start)
pluginspector mcp --http 127.0.0.1:8765  # Streamable HTTP at http://127.0.0.1:8765/mcp
```

`--http` accepts only a loopback host (`127.0.0.1`, `::1`, `localhost`); anything else exits
with status 2.

## Tools

| Tool | Arguments | Returns |
|---|---|---|
| `scan_plugin` | `target` (folder, archive, git URL or marketplace), `platforms` (optional list), `previous` (optional: the version installed now, as a folder or saved JSON report) | `safe_to_install`, and per plugin: `verdict`, `score`, `reasons`, `capability_card`, up to 50 active `findings` (`rule_id`, `severity`, `title`, `message`, `path`, `line`), `complete`; plus `errors` |
| `inventory` | `clients` (optional list) | the same shape, for every plugin installed on this machine |
| `explain_rule` | `rule_id` | the rule's catalog entry: title, severity, rationale, remediation, OWASP tags, references |

`safe_to_install` is true only when every plugin's verdict is SAFE and nothing failed.

## What the server will not do

- It never turns on the LLM review, OSV lookups or dependency downloads, whatever the agent
  asks: a tool call cannot make PluginSpector send plugin content anywhere. (A git URL target is
  cloned, as with `pluginspector scan`.)
- It never runs anything from the plugin it scans.
- Text from the scanned plugin in results (names, messages) has control characters removed;
  the server's instructions tell the agent to treat it as data, not instructions.

## Adding it to a client

Claude Code:

```sh
claude mcp add pluginspector -- npx -y pluginspector@1.1.1 mcp
```

Any client that takes an `mcpServers` JSON block:

```json
{
  "mcpServers": {
    "pluginspector": { "command": "npx", "args": ["-y", "pluginspector@1.1.1", "mcp"] }
  }
}
```

Pin the version, as above: an unpinned `npx -y` runner is exactly what rule MC1 warns about.
The [PluginSpector plugin](../plugin/README.md) sets this up for all five clients, with a skill
and an `/inspect-plugin` command.
