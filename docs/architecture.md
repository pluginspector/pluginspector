# Architecture

PluginSpector is a Python package (`python/src/pluginspector`) with its data in `shared/`
(client profiles, the rule catalog, prose patterns and data lists), thin TypeScript
packages in `ts/packages/` (the npm launcher, the GitHub Action, the VS Code extension and the
generated report types), PluginSpector as a plugin in `plugin/`, and PyInstaller packaging in
`packaging/`.

## The scan pipeline

```text
target ─▶ ingest ─▶ classify ─▶ parse ─▶ components ─▶ reach
                                                         │
report ◀─ redact ◀─ card ◀─ score ◀─ apply_reach ◀─ analyzers (enrich, then run)
```

| Stage | Module | What it does |
|---|---|---|
| ingest | `ingest/` | Turns the target into a local tree with limits: folder, single file, archive (`archive.py`, safe extraction), git clone (`git.py`, hardened `git`), marketplace sources, npm/PyPI packages (`packages.py`: download, digest check, unpack) and MCP Registry servers (`registry.py`: each server becomes a small portable plugin). `inventory.py` finds installed plugins for `inventory`. |
| dependencies | `deps/` | Reads a plugin's manifests, lockfiles and launch commands into `Dependency` records (`npm.py`, `python.py`, `launchers.py`, `collect.py`) and its registry overrides (`registries.py`); orders versions (`versions.py`) and matches them against OSV, from a snapshot or OSV.dev (`osv.py`). `http.py` is the only network code: HTTPS to a fixed host list, used only with `--online`. |
| classify | `classify/` | Decides what each file is from its **content** (`sniff.py`); the name only breaks ties. A hooks file is a hooks file wherever it lives. |
| parse | `parse/` | Tolerant parsers for each format: JSON with comments, safe YAML, Markdown front matter, TOML commands, hooks for every client, MCP configs, Bob modes. Parse problems become completeness issues, never crashes; a document nested more than 100 levels deep (`parse/depth.py`) is recorded as `too_deeply_nested`, so the scan is incomplete rather than blind. |
| components | `ir/` | Builds the `Plugin` model: manifests, components (skill, command, agent, hook, MCP server, mode, rule, doc …), text blocks the model will see, exec targets. `detect.py` picks the clients from the manifests; `marketplace.py` expands marketplaces. |
| reach | `reach/` | Applies `shared/profiles/*.yaml`: for each component and client, is it loaded, auto-run or not loaded. Resolves variables like `${CLAUDE_PLUGIN_ROOT}`. |
| references | `reach/references.py` | Follows what loaded components point at: a skill to its script, a script to its imports. A file is inert only when nothing that loads leads to it. |
| analyzers | `analyzers/` | One analyzer per area; see below. |
| runners | `reach/runners.py` | Finds the code behind `npm start`, `make x`, `uv run x` and the like, in the file that defines the script. |
| apply_reach | `scoring/reach_adjust.py` | Caps findings on components no target client loads at LOW, marks them inert, adds the CX4 note. |
| llm | `llm/` | Optional, only with `--llm-provider`: the review described in [LLM review](llm.md). See below. |
| score | `scoring/score.py` | Points, multipliers, diminishing repeats, bands, overrides ([Reports and scoring](reports.md)). |
| card | `scoring/card.py` | The capability card, from components and code summaries. |
| report | `report/` | Builds the `Report`, masks secrets (`redact.py`), cleans untrusted text (`sanitize.py`), renders terminal, JSON, Markdown and SARIF. |

With `--inspect-dependencies`, `engine.py` downloads each pinned dependency in the parent
process and hands the archives to one worker (`ingest/isolate.py`, the hidden command
`_inspect-worker`). Before it reads anything the worker installs an audit hook that refuses
sockets, child processes and native library loading, and moves into a network namespace on
Linux when the kernel allows it; on macOS the parent also runs it under `sandbox-exec`
(`shared/sandbox/macos.sb`). The worker unpacks each archive and runs the code, secrets and
signature analyzers on it; the parent turns what they find into SU8.

With `--llm-provider`, `engine.py` hands each plugin's findings, capability card and files to
`llm/stage.py` after the analyzers and scores the result twice: once statically, once with
the review applied (`scoring/score.py` `apply_llm_floor` keeps a non-SAFE verdict from
becoming SAFE). The `llm/` package:

| Module | What it does |
|---|---|
| `config.py` | `LlmOptions`, `Budget`, and the providers from `shared/llm/providers.yaml`. |
| `providers/` | One `Provider` interface: `http_api.py` (openai, openai-compatible, gemini, watsonx, ollama over `urllib`), `anthropic_sdk.py` (the official SDK, an optional extra), `cli.py` (agent CLIs in an empty directory with a reduced environment). |
| `http.py` | The only network code for LLM endpoints: endpoint check, no redirects, timeout, reply cap. |
| `redact.py` | Masks secrets, emails and home paths before anything is sent. |
| `judge.py` | Frames plugin text as data inside delimiters with a random value per request, validates replies against the job's schema, checks that quotes appear verbatim. |
| `jobs.py` | The review, check, intent, confirm and summary jobs: what each sends and how its reply becomes LM1–LM4, tags and explanations. |
| `stage.py` | Runs the jobs for one plugin within the scan's shared budget, applies the tags, writes `--llm-log`. |

Prompts live in `shared/llm/prompts/`.

`engine.py` wires the stages together (and, with `--jobs`, runs plugins in worker
processes); `cli.py` is the click front end; `api.py` is the Python API (`scan`,
`inventory`); `exit.py` turns a report and the gates into an exit code.

After the scan, two optional steps run on the finished report: `update/` compares it with a
previous version (`--previous`: `previous.py` loads a saved report or scans a target,
`compare.py` emits UP1–UP5 and CX5), and `baseline.py` marks accepted findings
(`--baseline`), which then count for neither the score nor the gates. `batch.py` drives
`pluginspector batch`; `mcp_server.py` serves the MCP tools. `models.py` holds every pydantic model; the JSON
schema in `shared/schema/` is generated from it (`make schema`).

## Analyzers

An analyzer has a `name`, the `rule_ids` it may emit, a `run(plugin, ctx)` that yields
findings, and optionally `enrich(plugin, ctx)`. The runner (`analyzers/runner.py`) calls
every `enrich` before any `run` (enrich may only add text blocks, for example MCP tool
descriptions found in server source), rejects findings for rules the analyzer did not
declare, and turns an analyzer crash into an `analyzer_error` completeness issue.

| Analyzer | Rules |
|---|---|
| `manifest.py`, `manifest_identity.py` | MF: manifest validity, identity and impersonation |
| `cross_client.py` | CX: the same plugin behaving differently across clients |
| `prose.py` | PJ, JB, EX, PV, AY, SL, MM, TU, RG, TG, OU: pattern engine over every text block |
| `unicode.py` | PJ3–PJ7: hidden and confusable characters |
| `code.py` | CA, TF, PE, PV2, MM2, EX4: from code summaries |
| `secrets.py` | SE1–SE3 |
| `hooks.py` | HK1–HK11 |
| `mcp.py` | MC1–MC10: server configs, language server launches |
| `mcp_tools.py` | MT1–MT3, ML1–ML2: tool definitions in server source |
| `agents.py` | CM, AG, BM: commands, agents, Bob modes |
| `supply_chain.py` | SU1–SU8: known vulnerabilities, typosquats, sources, registries, install scripts, lockfiles, dependency code |
| `signatures.py` | SG1: the YARA signature pack |
| `marketplace.py` | MK1–MK6, AP1: marketplace pinning, install policy, names, sources, `migratedTo`, Codex app ids |

## Code summaries

`code/` parses source into a language-neutral `CodeSummary` (`model.py`): sources
(env vars, credential files, stdin, tool input, network responses), sinks (shell, eval,
network, file writes), calls, URLs and flows between them. `shell.py` and `js.py` use
tree-sitter; `python.py` uses the standard `ast`. `lexical.py` reads ten more languages line by
line, and a program handed to an interpreter (`python3 -c`, a heredoc) is judged in its own
language. Every parser is capped by size, depth
and time. `summaries.py` caches one summary per file per scan, so the code, hooks and MCP
analyzers judge a script the same way however it is reached. `mcp_tools.py` extracts MCP
tool definitions (name, description, parameters) from Python and JS/TS servers.

## Data in `shared/`

| Path | Contents |
|---|---|
| `profiles/*.yaml` | Per client: manifests, component globs, auto-run kinds, variables, install roots. Rendered to [docs/clients](clients/README.md). |
| `rules/catalog.yaml` | Every rule: ID, title, severity, status, rationale, remediation, OWASP tags. Rendered to [docs/rules](rules/README.md). |
| `rules/patterns/*.yaml` | Prose rules as regexes with `any` / `unless` lists and a confidence. |
| `data/` | Known MCP servers, built-in command names, suspicious hosts, secret formats, hook events, the top npm and PyPI packages (SU2), known Codex app ids (AP1). |
| `signatures/yara/*.yar` | The signature pack for SG1 ([README](../shared/signatures/README.md)). |
| `sandbox/macos.sb` | The `sandbox-exec` profile for the dependency inspect worker. |
| `llm/providers.yaml`, `llm/prompts/` | LLM providers (endpoints, credential variables, default models, CLI arguments) and the job prompts. |
| `schema/` | The generated JSON report schema. |

The wheel bundles `shared/` as `pluginspector/_shared`; `_paths.shared_dir()` finds it in
the wheel, a PyInstaller binary or the repository.

## Tests

| Path | What |
|---|---|
| `tests/fixtures/rules/<ID>/positive*`, `negative*` | Minimal plugins that must and must not trigger each rule. |
| `tests/fixtures/plugins/` | Whole plugins per client, used by end-to-end and golden tests. |
| `tests/golden/` | Expected reports; regenerate with `PLUGINSPECTOR_UPDATE_GOLDEN=1`. |
| `tests/corpus/synthetic/` | 24 attack plugins with expected detections (`expected.yaml`); the suite requires 100%. |
| `tests/corpus/evasion/` | 234 attacks written to get past the scanner (`cases.yaml`); none may come out SAFE except the listed known misses. |
| `tests/llm/` | The LLM stage against scripted providers (`fakes.py`); no test calls a real provider unless marked `live`. |
| `tests/corpus/injection/` | Plugins that try to steer the LLM review, run against an obedient and a vigilant stand-in model (`tests/e2e/test_injection_corpus.py`). |
| `tests/perf/` | The spec's performance budgets (100-file plugin < 5 s, inventory of 50 plugins < 60 s), marker `perf`, run by `make perf` and on Linux in CI. `build.py` writes the benign test plugin of any size. |
| `tests/fuzz/` | Parser fuzzing: Hypothesis properties over shared targets (`targets.py`), the atheris harness and its seeds, and the deep-nesting cases. `make fuzz` runs the long profile. |
| `tests/update/`, `tests/fixtures/rules/UP*/` | Update-risk rules: each fixture has a `<polarity>-previous/` sibling. |
| `tests/test_mcp_server.py` | The MCP tools, in memory and over stdio. |
| `tests/e2e/test_intake_recipe.py` | The marketplace intake recipe on `examples/marketplace-intake/sample/`. |
| `ts/packages/*/test/` | `node:test` suites for the launcher, the Action, the extension and the report types. |
| `tests/e2e/` | Corpus tests (`-m corpus`): every public plugin builds, false-positive budget, Bob ⊇ Claude. |

The public corpus is fetched by `make corpus` into `python/tests/corpus/.cache/` (not
committed). `make precision` writes per-rule hit statistics over it to
`build/precision.json`; `make precision-llm LLM_PROVIDER=…` compares static and reviewed
verdicts in `build/precision-llm.json`.
