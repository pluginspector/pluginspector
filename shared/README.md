# shared/

Data used by every PluginSpector surface (Python engine, TypeScript tools):

- `schema/` — the JSON Schema of the report (`pluginspector-report/1`), exported from the Python models. Do not edit by hand: run `make schema`.
- `schemas/vendored/` — upstream manifest schemas, kept for validation.
- `profiles/` — one YAML profile per client: what it loads, from where, and when.
- `rules/catalog.yaml` — every rule: id, title, severity, tags.
- `data/` — word lists (well-known plugin names, and similar).
