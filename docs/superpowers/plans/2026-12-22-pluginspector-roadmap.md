# PluginSpector implementation roadmap (index of plans)

**Spec:** `docs/PLAN.md`. Each plan below produces working, releasable software on its own and is written in full (task-by-task, test-first) when the plan before it is finished, so it can use the real interfaces from the code. Global Constraints in plan 1 apply to every plan. Nothing is committed by the executor; the maintainer handles git.

| # | Plan | Spec phases | Ships | Status |
|---|---|---|---|---|
| 1 | [Foundation](2026-12-22-pluginspector-foundation.md) | 0, 1, 1b | `scan`, `inventory`, `card`, `rules`; 5 client profiles; MF + CX rules; JSON + terminal | written |
| 2 | [Core static analysis + v0.1 release](2026-12-22-pluginspector-core-analysis.md) | 2 | Hook, MCP, command/agent/mode, prose, Unicode, secrets, code rules; Markdown + SARIF; standalone binaries; npm launcher; **v0.1 on PyPI and npm** | written |
| 3 | [Supply chain](2026-12-23-pluginspector-supply-chain.md) | 3 | OSV, typosquats, YARA, isolated dependency inspection, MCP Registry scanning; **v0.2** | written |
| 4 | [LLM stage](2026-12-23-pluginspector-llm-stage.md) | 4 | Bring-your-own providers, confirm/explain, intent mismatch, redaction, budgets; **v0.3** | written |
| 5 | [Workflow + TypeScript surfaces](2026-12-23-pluginspector-workflow.md) | 5 | diff/update risk, baseline, batch, MCP server, GitHub Action, VS Code extension, PluginSpector-as-a-plugin; **v0.4** | written |
| 6 | [Hardening + v1.0](2026-12-23-pluginspector-v1.md) | 6 | Fuzzing, perf, docs site, HTML report, GHCR, Homebrew, signed releases, benchmarks; **v1.0** | written |

---

## Plan 2: Core static analysis and v0.1 (≈ 3.5 weeks)

Tasks (each test-first with positive and negative fixtures per rule, per applicable client):
1. **Text-block engine** — `analyzers/prose.py`: a pattern DSL in `shared/rules/patterns/*.yaml` (regex + required context words + negative context), line/column mapping into `TextBlock.location`. Rules PJ, JB, EX (prose), AY, SL, MM (prose), TU (prose), RG (prose), TG.
2. **Unicode analyzer** — bidi controls, zero-width, tag characters, mixed-script confusables in identifiers, whitespace padding, hidden HTML comments in Markdown (PJ sub-rules).
3. **Hooks analyzer** — HK1–HK11. Shell parsing with `tree-sitter-bash` (new dependency, approved in this plan) for `curl|sh`, `base64 -d|sh`, writes to agent config dirs (`~/.claude`, `~/.codex/config.toml`, `~/.bob/settings`, `~/.gemini`, `~/.copilot`, shell rc files), unquoted `$TOOL_INPUT`-style interpolation; follows `referenced_by` scripts.
4. **MCP config analyzer** — MC1–MC8 (unpinned runners from `is_pinned`, plain-http remote, hardcoded secrets, broad env passthrough, tunnel/paste/IP hosts list in `shared/data/suspicious_hosts.txt`, name shadowing via `shared/data/known_mcp_servers.txt`, `auth: none` remote, catalog `setup.instructions` asking to run commands).
5. **MCP tool definitions** — static extraction of tool names/descriptions/schemas from bundled server source (Python decorators, TS `server.tool(...)`/`registerTool`), fed to ML and MT rules.
6. **Commands, agents, modes** — CM1–CM3, AG1–AG3, BM1–BM3, Gemini TOML `!{...}` shell expansion, Copilot `.agent.md` tool lists.
7. **Code analyzers** — `code_python.py` (stdlib `ast`: CA + TF), `code_js.py` and `code_shell.py` (`tree-sitter` JS/TS/bash: CA + TF); sources: env, files, stdin, tool input; sinks: network, shell, eval, file writes outside the root (fills `writes_outside_project` on the card).
8. **Secrets** — known token formats + entropy; evidence masked (`abcd…wxyz`).
9. **Network inventory** — every URL/host in code and configs to the card; suspicious-host rules.
10. **Markdown and SARIF reports** — SARIF 2.1.0 with `security-severity`, stable `partialFingerprints`, validated against the official schema in tests; `--report sarif=…`, `--report markdown=…`.
11. **Synthetic malicious corpus** (defanged, `*.invalid` hosts) — one plugin per attack listed in `docs/PLAN.md` §10, for each relevant client; test asserts 100% detection at the expected severity.
12. **False-positive budget** — corpus test asserts < 5% of public-corpus plugins rated DO NOT INSTALL; per-rule precision report written to `build/precision.json`.
13. **Standalone binaries + npm launcher** — PyInstaller builds for macOS arm64/x64, Linux x64/arm64, Windows x64 in CI; `ts/packages/npm-cli` (npm workspaces, TypeScript) downloads the matching binary from GitHub Releases, verifies its Sigstore bundle, caches it, and execs it; `npx pluginspector --version` e2e test in CI.
14. **Release v0.1** — PyPI trusted publishing, npm provenance, GitHub Release with binaries, SBOM, checksums.

Exit: synthetic corpus 100% detected; FP budget met; `uvx pluginspector` and `npx pluginspector` both work on all three OSes.

## Plan 3: Supply chain (≈ 1.5 weeks)

1. Manifest/lockfile readers: `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements*.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock`.
2. OSV client (batch query) with offline snapshot (`PLUGINSPECTOR_OSV_DB_PATH`), cache, and timeouts; SU known-vulnerable rule.
3. Typosquat detection against top-N package lists (`shared/data/top_npm.txt`, `top_pypi.txt`) using `utils.similarity`.
4. Install-script and source-redirection rules (git/URL/tarball dependencies, registry overrides in `.npmrc`/`pip.conf`).
5. YARA signature pack (`signatures/yara/`) + SG rules (`yara-python`, approved in this plan); pack updatable without a release.
6. `--inspect-dependencies`: fetch tarballs/wheels into an isolated worker process (Linux: seccomp + no network after fetch; macOS: `sandbox-exec` profile; Windows: job object + restricted token), unpack with the Task 4 limits, scan contents with the plan-2 analyzers; never run install scripts.
7. MCP Registry: `scan registry:<snapshot.json>` and `registry:<server-name>`, comparison with `--previous`.
8. MK/AP rules (marketplace pinning, install-by-default, impersonation, source mismatch, Gemini `migratedTo`).

Exit: known-vulnerable fixtures flagged online and offline; isolation test proves the worker cannot open a socket after fetch.

## Plan 4: LLM stage (≈ 2 weeks)

1. Provider interface (`llm/providers/base.py`: `complete_json(system, user, schema, budget) -> dict`) and adapters: Anthropic, OpenAI, Google Gemini, IBM watsonx.ai, OpenAI-compatible endpoint, Ollama, and CLI providers (`claude -p`, `codex exec`, `gemini -p`, Copilot CLI, Bob CLI). No default provider; `--llm-provider` required to enable.
2. Redaction (`llm/redact.py`): secrets, emails, home paths; record exact bytes sent per provider in `llm_usage`.
3. Prompt-injection-hardened judge: randomized delimiters, data-only framing, JSON-schema output, no tools; injection test corpus must never flip a verdict to SAFE.
4. Jobs: confirm/dispute findings (`llm-unconfirmed` tag), intent-mismatch check (manifest/description vs hooks, MCP and scripts), plugin summary.
5. Budgets: tokens, wall time (`PLUGINSPECTOR_MAX_WORKFLOW_SECONDS`, default 1080), temperature/seed, output language.
6. Recorded-response test harness (no live calls in CI; a `live` marker for manual runs).

Exit: FP rate on the public corpus drops measurably with LLM on; injection corpus green.

## Plan 5: Workflow features and TypeScript surfaces (≈ 3 weeks)

1. `diff`/`--previous` + UP1–UP5 and CX5 (Gemini `excludeTools`, Copilot policy loosening).
2. Baseline file (`.pluginspector-baseline.yaml`): fingerprints + reason + expiry; `pluginspector baseline`.
3. Batch scanning: `--jobs N`, `pluginspector batch <list-file>`, resumable output directory.
4. MCP server (`pluginspector mcp`, stdio and loopback HTTP via FastMCP — approved here): `scan_plugin`, `inventory`, `explain_rule`.
5. GitHub Action (`ts/packages/action`, JavaScript action on node24): download verified binary, run, upload SARIF, post/update one PR comment; GitLab CI template; pre-commit hook.
6. VS Code extension (`ts/packages/vscode`): command "PluginSpector: Scan this plugin", Problems panel from SARIF, CodeLens on `hooks.json`/`mcp.json`, status bar verdict; works offline; published to VS Code Marketplace and Open VSX.
7. Report types package (`ts/packages/report-types`) generated from `shared/schema/` with `json-schema-to-typescript`; CI drift check.
8. PluginSpector as a plugin for all five clients (`plugin/`): one tree with `.claude-plugin/plugin.json`, portable `plugin.json` (Bob, Codex, Copilot), `gemini-extension.json`; skill `plugin-inspector` + command `/inspect-plugin` calling the MCP server; scanned by PluginSpector itself in CI with a SAFE verdict required.
9. Marketplace intake recipe (docs + example workflow) running on a sample marketplace repo.

Exit: every row of `docs/PLAN.md` §5.3 parity checklist done; intake gate green on the sample marketplace.

## Plan 6: Hardening and v1.0 (≈ 2 weeks)

1. Fuzzing: Hypothesis property tests + atheris harnesses for JSONC, YAML, TOML, frontmatter, archives, hooks/MCP parsers.
2. Performance budget tests: 100-file plugin < 5 s without LLM; inventory of 50 plugins < 60 s.
3. Docs site (MkDocs Material on GitHub Pages at the project domain): quick start, client pages and rule pages from `gen_docs.py`, CI recipes, threat model.
4. HTML single-file report and CycloneDX AI-BOM output.
5. Distribution: GHCR image (non-root, read-only rootfs), Homebrew tap, Sigstore-signed artifacts, SBOMs, reproducible build check.
6. Published benchmarks per release (detection rate, FP rate, scan time) generated by CI.
7. v1.0 release checklist and SECURITY.md response process dry run.

Exit: v1.0 on PyPI, npm, GHCR, Homebrew, GitHub Marketplace, VS Code Marketplace and Open VSX.
