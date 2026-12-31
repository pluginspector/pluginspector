# Feature checklist

The design ([PLAN.md](PLAN.md) §5.3) lists the capabilities of a skill scanner such as
[SkillSpector](https://github.com/NVIDIA/SkillSpector), done independently, plus what PluginSpector
adds. This page says where each one lives and how to use it, and what is still missing.

## Compared with SkillSpector

Measured on 30 December 2026 with SkillSpector 2.14.0 and PluginSpector 1.5.0, both without AI. We
wrote the samples ourselves, so read the numbers as a guide and not as a ranking.

| Samples | SkillSpector | PluginSpector |
|---|---|---|
| 86 small skills, one or more for each kind of check in SkillSpector's list | something found in 66 | something found in 72 (1.4.1: 36) |
| 30 more, written after our new rules | something found in 16 | something found in 27, and in 30 after fixing the misses |

The new rules were written with the 86 samples at hand, so the second row is the fairer one.

**What SkillSpector reports and PluginSpector does not**

| Check | Why |
|---|---|
| Any upload, to a server or to cloud storage | Shown in the capability card, not as a problem: most honest plugins do it |
| Requests to private network addresses | Same |
| Tools that a skill uses and does not declare | Not checked |
| Harmful content, such as dangerous recipes | Only with the optional AI review |
| Skills that answer to built-in commands such as `/login` | Checked for commands (CM3), not for the text of skills |

**What neither of them found in our samples:** a skill that lists other installed skills, one that
rewrites its own `SKILL.md`, a description stuffed with keywords, and orders to switch to a paid
model.

Both can fetch and scan what a skill links to: `--transitive` in SkillSpector, `--follow-links` here
since 1.6.0. SkillSpector looks at every link to a supported site. PluginSpector follows only the ones
that the text tells the agent to use, and names them also when the option is off. SkillSpector can go
deeper and also supports Hugging Face.

## Where each capability lives

| Capability | How to use it | Where it lives |
|---|---|---|
| Two-stage pipeline: static analysis, then an optional LLM review | `scan`; `--llm-provider NAME` | `analyzers/`, `llm/` ([LLM review](llm.md)) |
| Content and code patterns, OWASP-tagged | `rules list` | `shared/rules/` ([rules](rules/README.md)) |
| Python, JavaScript/TypeScript and shell behavior analysis, taint tracking | always on | `code/` |
| YARA signatures | always on | `shared/signatures/yara/` |
| OSV lookups, online or from an offline snapshot | `--online`, `--osv-db PATH` | `deps/osv.py` |
| Dependency inspection in an isolated worker | `--inspect-dependencies` | `ingest/isolate.py` |
| Typosquatting, obfuscation, dependency source redirection | always on (SU, MF3) | `analyzers/supply_chain.py` |
| MCP least privilege and tool poisoning, MCP config rules | always on (ML, MT, MC) | `analyzers/mcp*.py` |
| Inputs: folder, git URL, archive, single file, recursive collections, packages | `scan TARGET`, `--recursive` | `ingest/` |
| MCP Registry snapshots and named servers, comparison with an earlier report | `scan registry:…`, `--previous REPORT` | `ingest/registry.py`, `update/` |
| Scan the files and repositories a plugin links to | `--follow-links` | `follow.py`, `reach/links.py` |
| Batch scanning in parallel | `scan --recursive --jobs N`, `batch LIST_FILE` | `engine.py`, `batch.py` |
| Ingest caps (bytes, archive members, zip-bomb ratio, symlinks, paths) | always on | `ingest/limits.py` |
| Terminal, JSON, Markdown, SARIF; several reports from one scan | `--format`, `--report FMT=PATH` | `report/` |
| HTML report | `--format html`, `--report html=PATH` | `report/html.py` ([reports](reports.md#html)) |
| AI-BOM (CycloneDX 1.6) | `--format aibom`, `--report aibom=PATH` | `report/aibom.py` ([reports](reports.md#ai-bom)) |
| Versioned JSON report with risk, findings, components, completeness, token usage | `--format json` | `shared/schema/` ([reports](reports.md)) |
| Risk score: severity points, confidence, diminishing repeats, multipliers, cap 100 | always on | `scoring/score.py` |
| Exit codes and gates: findings, incomplete scans, coverage | `--fail-on`, `--fail-on-incomplete`, `--min-coverage` | `exit.py` |
| Baseline / false-positive suppression | `baseline TARGET`, `scan --baseline FILE` | `baseline.py` |
| MCP server (stdio or loopback HTTP) | `mcp`, `mcp --http 127.0.0.1:PORT` | `mcp_server.py` ([MCP server](mcp.md)) |
| LLM providers, API and agent CLIs | `--llm-provider` | `shared/llm/providers.yaml` |
| Configuration: provider, model, budget, language, workflow deadline | `--llm-*`, `PLUGINSPECTOR_*` | `llm/config.py` |
| Docker image (non-root, read-only root, signed) | `ghcr.io/pluginspector/pluginspector` | `packaging/docker/Dockerfile` |
| Bundled integration for agent tools | the PluginSpector plugin | `plugin/` |
| Python API | `from pluginspector import scan, inventory` | `api.py` |

Beyond a skill scanner:

| Capability | How to use it | Where it lives |
|---|---|---|
| Whole-plugin scanning: hooks, MCP configs, commands, agents, modes, LSP, apps | `scan` | `analyzers/` |
| Five client profiles with per-client reachability | `--platform` | `shared/profiles/` ([clients](clients/README.md)) |
| Capability card | `card TARGET` | `scoring/card.py` |
| Update-risk diffs (UP1–UP5, CX5) | `diff OLD NEW`, `scan --previous` | `update/` |
| Marketplace scanning and intake gate | `scan <marketplace>`, [intake recipe](../examples/marketplace-intake/README.md) | `ir/marketplace.py` |
| Installed-plugin inventory | `inventory` | `ingest/inventory.py` |
| Unicode and secret detection | always on | `analyzers/unicode.py`, `analyzers/secrets.py` |
| Cross-client consistency rules | always on (CX) | `analyzers/cross_client.py` |
| GitHub Action, GitLab template, pre-commit hook | [Running in CI](ci.md) | `ts/packages/action/`, `ci/gitlab/`, `.pre-commit-hooks.yaml` |
| VS Code extension | [VS Code](vscode.md) | `ts/packages/vscode/` |
| npm launcher | `npx pluginspector` | `ts/packages/npm-cli/` |
| TypeScript report types | `@pluginspector/report-types` | `ts/packages/report-types/` |

Release and quality:

| Capability | How to use it | Where it lives |
|---|---|---|
| Parser fuzzing (Hypothesis in every test run, atheris weekly) | `make fuzz` | `python/tests/fuzz/`, `.github/workflows/fuzz.yml` |
| Performance budgets: 100-file plugin < 5 s, inventory of 50 < 60 s | `make perf` | `python/tests/perf/` |
| Benchmarks per release: detection rate, false-positive rate, scan time | `make benchmark` | `scripts/benchmark.py` ([benchmarks](benchmarks.md)) |
| Docs site, one page per rule and per client | `make site` | `mkdocs.yml`, `.github/workflows/pages.yml` |
| Homebrew formula, attached to each release | `pluginspector.rb` on the release page | `scripts/gen_homebrew.py` |
| Signed release artifacts, SBOMs, build provenance | `gh attestation verify FILE --repo pluginspector/pluginspector` | `.github/workflows/release.yml` |
| Reproducible builds (sdist, wheel, npm launcher) | `make repro` | `scripts/repro_check.sh` |
| Security response process | [security response](security-response.md) | `SECURITY.md` |
