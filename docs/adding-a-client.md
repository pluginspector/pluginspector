# Adding a client

A client (an agent tool that loads plugins) is described by data: a profile in
`shared/profiles/<client>.yaml`. Most new clients need a profile, fixtures and, only if
they introduce a new file format, a parser.

## 1. Research the client

From the client's own documentation, write down:

- the manifest file(s) and where they live;
- each component kind it loads (skills, commands, agents, hooks, MCP servers, modes,
  rules …) and the paths or manifest fields it loads them from;
- what runs without asking (hooks, MCP servers at startup);
- the variables it expands in commands (`${CLAUDE_PLUGIN_ROOT}` and similar);
- where it installs plugins on disk, user-level and project-level.

Cite the documentation at the top of the profile.

## 2. Write the profile

```yaml
# Example Client. Sources: example.invalid/docs/plugins
platform: example
manifests: [{glob: "example-plugin.json", kind: manifest_plugin}]
components:
  skill: ["skills/*/SKILL.md"]
  command: ["commands/**/*.md"]
  hook: ["hooks/hooks.json"]
  mcp_server: [".mcp.json"]
manifest_component_fields:
  commands: command
  mcpServers: mcp_server
auto_run_kinds: [hook, mcp_server]
variables: {EXAMPLE_PLUGIN_ROOT: root}
install_roots:
  - {path: "~/.example/plugins", depth: 2}
  - {path: "{project}/.example/plugins", depth: 2}
```

Look at the existing profiles for every key in use; `reach/profiles.py` is the schema. A
client with several layouts gets one profile per variant (see `copilot.yaml` and
`copilot-legacy.yaml`).

If the client writes its own fields into a manifest when it installs a plugin, list them
under that manifest's `install_fields` (see `bob.yaml`), so MF1 does not blame the author
for them.

Add the client to the `Platform` enum in `models.py`, and its display name to
`CLIENT_NAMES` in `scripts/gen_docs.py`.

## 3. New file formats

If the client brings a format PluginSpector does not parse yet (a new hooks schema, a new
manifest), add:

- content sniffing in `classify/sniff.py`, so the file is recognised wherever it is;
- a tolerant parser in `parse/` that records problems as completeness issues;
- mapping into the existing component models in `ir/components.py`, so every analyzer
  works on it unchanged.

## 4. Fixtures and tests

- A whole-plugin fixture in `python/tests/fixtures/plugins/<client>-basic/`, with a golden
  report (`PLUGINSPECTOR_UPDATE_GOLDEN=1 uv run pytest tests/e2e -k golden`).
- Client variants of the important rule fixtures, for example
  `tests/fixtures/rules/HK2/positive-<client>/`.
- A synthetic attack for the client in `tests/corpus/synthetic/` with its expected rules
  in `expected.yaml`.
- Public plugins for the client in `scripts/fetch_corpus.py`, so the corpus tests cover it.

## 5. Docs

`make docs` generates `docs/clients/<client>.md` from the profile. Add the client to the
README and to the CLI's `--platform` help.
