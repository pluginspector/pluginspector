# Workflow Features and TypeScript Surfaces Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make PluginSpector usable in the places plugins are reviewed — update diffs, accepted-finding baselines, batch runs, an MCP server, CI (GitHub Action, GitLab, pre-commit), VS Code, and as a plugin for all five clients — and finish every row of the spec's parity checklist that belongs to phase 5.

**Architecture:** All analysis stays in Python. New Python modules: `api.py` (the public `scan()`), `update/` (compare two plugin reports: UP1–UP5, CX5), `baseline.py`, `batch.py`, `mcp_server.py`. The TypeScript side stays thin: `report-types` (generated from the JSON Schema), `action` (a dependency-free JavaScript action that runs the CLI and talks to the GitHub REST API), and `vscode` (runs the CLI, maps SARIF to diagnostics). `plugin/` is PluginSpector packaged as a plugin whose skill and command call the MCP server.

**Tech Stack:** Python 3.12, click, pydantic, `concurrent.futures`; optional `mcp>=2.4` SDK (extra `pluginspector[mcp]`); TypeScript 7 with `node:test`; `json-schema-to-typescript` (dev only); `@types/vscode` (dev only).

**Spec:** `docs/PLAN.md` (§1 goal 6 update risk; §5.2 UP rules and CX5; §5.3 parity rows for batch, baseline, MCP server, integrations, Python API; §6 CLI `diff`, `baseline`, `mcp`, `--previous`, `--baseline`, `--jobs`; §8 integrations 1–5; §9 scanner security; §11 repo layout `ts/packages/*`, `plugin/`). Roadmap: `docs/superpowers/plans/2026-12-22-pluginspector-roadmap.md` (Plan 5).

## Global Constraints

- Plans 1–4 Global Constraints apply, amended here.
- **Runtime dependencies stay Plan 4's list.** One new optional extra: `mcp` (`pluginspector[mcp]` = `mcp>=2.4`), imported only by `pluginspector mcp`; the dev group and the standalone binary include it.
- **Never execute scanned content** (spec §9). New subprocesses are allowed only in: `batch`/`--jobs` worker processes (our own interpreter, no scanned text in argv) and the TypeScript surfaces running the PluginSpector CLI.
- **A baseline is only ever read from the path the user passes** (`--baseline PATH`); a `.pluginspector-baseline.yaml` inside a scanned plugin is data, never configuration.
- **The MCP server is local-only:** stdio by default; `--http HOST:PORT` accepts only a loopback host (`127.0.0.1`, `::1`, `localhost`). Its tools never turn on the LLM stage, `--online` or `--inspect-dependencies`.
- New rule IDs are not added; UP1–UP5 and CX5 move from `planned` to `active` (IDs, titles, severities as in `shared/rules/catalog.yaml`). They are emitted only when a previous version is given.
- Report schema stays `pluginspector-report/1`; new fields are optional. Regenerate with `make schema`.
- TypeScript packages: Node ≥ 18 for libraries and the VS Code extension's tests; the Action runs on `node24`. No runtime npm dependencies in `action` or `vscode` (Node built-ins and the `vscode` API only). CI runs `npm run build && npm test` on Node 18 and 22.
- Publishing (PyPI, npm, GitHub Marketplace, VS Code Marketplace, Open VSX) is the maintainer's step and is out of scope; the packages must build and their tests pass.
- Version **0.4.0**. Branch `workflow`, one commit per task, author `nach-os <35916341+nach-os@users.noreply.github.com>`, no trailers. PR to `main` at the end.
- Every task ends with the checkpoint: `cd python && uv run pytest -q && uv run ruff check . && uv run ruff format --check . && uv run mypy src && cd .. && make docs-check`, plus `make ts-test` for tasks that touch `ts/`.

## Review Focus

1. **`--previous` that cannot be compared** (a JSON file that is not a `pluginspector-report/1`, a report of a different plugin, a target that fails to ingest): exit 2 with one clear message for unreadable input; a plugin with no counterpart in the previous scan gets no UP findings and one line in `errors`. Test: Task 3 `test_previous_mismatch`.
2. **Baseline file problems** (invalid YAML, wrong top-level shape, an entry past its `expires` date, an entry for another plugin): invalid file → exit 2 with the file name; expired entry → not applied and listed in `errors`; other-plugin entry → ignored. Test: Task 4 `test_baseline_problems`.
3. **A plugin that ships its own baseline file** suppresses nothing. Test: Task 4 `test_baseline_in_plugin_is_ignored`.
4. **`batch` interrupted half-way** (a report file partly written, or missing): the rerun rescans exactly the targets without a valid report; reports are written via temp file + rename. Test: Task 6 `test_batch_resumes`.
5. **CI tokens without write access** (fork PRs: SARIF upload or PR comment answer 403): the Action warns and the step result is still decided by the scan's exit code; `--http 0.0.0.0:8000` for the MCP server exits 2. Tests: Task 9 `comment and upload failures only warn`, Task 7 `test_http_must_be_loopback`.

---

## File map

| File | Responsibility |
|---|---|
| `python/src/pluginspector/engine.py` | renamed from `scan.py` (the scan pipeline); gains the `--jobs` pool |
| `python/src/pluginspector/api.py` | `scan()`, `diff()`, re-exported from `pluginspector` |
| `python/src/pluginspector/update/compare.py` | UP1–UP5 and CX5 from two `PluginReport`s |
| `python/src/pluginspector/update/previous.py` | load a previous version: a JSON report or any scan target |
| `python/src/pluginspector/baseline.py` | baseline file model, write, apply |
| `python/src/pluginspector/batch.py` | `batch` command: list file, output dir, resume, summary |
| `python/src/pluginspector/mcp_server.py` | MCP tools `scan_plugin`, `inventory`, `explain_rule` |
| `ts/packages/report-types/` | `index.d.ts` generated from `shared/schema/` |
| `ts/packages/action/` | `action.yml`, `src/*.ts`, committed `dist/` |
| `ts/packages/vscode/` | the VS Code extension |
| `ci/gitlab/pluginspector.gitlab-ci.yml`, `.pre-commit-hooks.yaml`, `pyproject.toml` (repo root, pre-commit shim) | other CI integrations |
| `plugin/` | PluginSpector as a plugin for all five clients |
| `examples/marketplace-intake/` | intake recipe: sample marketplace + workflow |

---

### Task 1: Python API and module rename

**Files:**
- Rename: `python/src/pluginspector/scan.py` → `engine.py` (update every import in `python/`, `scripts/`, `docs/`)
- Create: `python/src/pluginspector/api.py`
- Modify: `python/src/pluginspector/__init__.py`
- Test: `python/tests/test_api.py`

**Interfaces:**
- Produces: `pluginspector.scan(target: str, *, platforms: Iterable[str | Platform] | None = None, recursive: bool = False, previous: str | None = None, baseline: str | Path | None = None, options: ScanOptions | None = None) -> Report`. Task 1's `scan()` takes `platforms`, `recursive` and `options`; Task 3 adds `previous`, Task 4 adds `baseline`. `pluginspector.ScanOptions`, `pluginspector.Report` re-exported. `__all__ = ["Report", "ScanOptions", "__version__", "scan"]`.

- [ ] **Step 1: Write the failing test** `test_scan_function_is_public`: `from pluginspector import scan, Report`; `r = scan(str(FIX / "plugins" / <any clean fixture>), platforms=["claude"])`; `assert isinstance(r, Report) and r.plugins[0].plugin.targets == {Platform.CLAUDE}`; `assert callable(pluginspector.scan)` after `import pluginspector.engine` (the attribute stays the function). `test_unknown_platform_raises`: `scan(..., platforms=["vim"])` raises `ValueError`.
- [ ] **Step 2: Run** `uv run pytest tests/test_api.py -q` — Expected: FAIL (ImportError).
- [ ] **Step 3:** `git mv` the module, `sed` the imports (`pluginspector.scan` → `pluginspector.engine`; check `mock.patch("pluginspector.scan.…")` strings too), write `api.py`, re-export in `__init__.py`.
- [ ] **Step 4: Run** the checkpoint — Expected: all green.
- [ ] **Step 5: Commit** "Python API: from pluginspector import scan".

### Task 2: Update-risk comparison (UP1–UP5, CX5)

**Files:**
- Create: `python/src/pluginspector/update/__init__.py`, `update/compare.py`
- Modify: `shared/rules/catalog.yaml` (UP1–UP5, CX5 `status: active`), `python/tests/analyzers/test_framework.py` (registration includes `UPDATE_RULE_IDS`)
- Fixtures: `python/tests/fixtures/rules/<ID>/{positive,positive-previous,negative,negative-previous}/` for UP1–UP5 and CX5
- Test: `python/tests/update/test_compare.py`

**Interfaces:**
- Produces: `UPDATE_RULE_IDS: tuple[str, ...] = ("UP1", "UP2", "UP3", "UP4", "UP5", "CX5")`; `compare(old: PluginReport, new: PluginReport, rules: dict[str, Rule]) -> list[Finding]` (findings built with `make_finding`, tag `update`, located at the new component / file).
- What each rule compares (only between the two reports; no file access):
  - **UP1**: a hook whose `(event, matcher, command)` is new; or the same `(event, command)` whose matcher went from specific to wildcard/absent (`None`, `""`, `*`, `.*`).
  - **UP2**: each `capability_card.network` entry in new but not in old.
  - **UP3**: an MCP server with the same name whose `url`, `command`, `args` or `transport` changed (evidence `old → new`).
  - **UP4**: new entries in `runs_automatically`, `launches_processes`, `reads_credentials`, `writes_outside_project` (one finding per list, evidence lists the additions), or new components of kind `mcp_server`, `hook`, `lsp`, `agent`.
  - **UP5**: the multiset of `(path, sha256)` over `plugin.files` differs and `plugin.version` is equal (both `None` counts as equal).
  - **CX5**: a Gemini manifest (`gemini-extension.json`) `excludeTools` entry removed (or the key dropped); a Copilot agent (`com.github.copilot/agents/*.agent.md`) whose frontmatter `tools` list was removed, gained `*`, or gained entries.

- [ ] **Step 1: Write the failing tests**: `test_rule_fixture[ID-positive|negative]` for all six rules (scan `<polarity>-previous` and `<polarity>` with `scan()`, then `compare`; positive → the rule fires, negative → it does not); `test_up3_evidence_shows_change` (`"→" in f.evidence`); `test_same_report_no_findings` (`compare(r, r) == []`); `test_registration` passes with the six IDs active.
- [ ] **Step 2: Run** — Expected: FAIL (module missing).
- [ ] **Step 3:** implement `compare`; flip the catalog statuses; `make docs`.
- [ ] **Step 4: Run** the checkpoint — Expected: green (the fixture-corpus test scans the new fixture folders too).
- [ ] **Step 5: Commit** "Update risk: UP1–UP5 and CX5".

### Task 3: `--previous` and `pluginspector diff`

**Files:**
- Create: `python/src/pluginspector/update/previous.py`
- Modify: `python/src/pluginspector/cli.py`, `engine.py` (`ScanOptions.previous: str | None`), `api.py` (`previous=`), `docs/cli.md`
- Test: `python/tests/update/test_previous.py`, `python/tests/test_scan_cli.py`

**Interfaces:**
- Produces: `load_previous(spec: str, options: ScanOptions) -> Report` (a file that parses as JSON with `"schema": "pluginspector-report/1"` is loaded with `Report.model_validate`; a JSON file with another `schema` raises `IngestError("…not a pluginspector-report/1 report")`; anything else is scanned with the same platforms and LLM off); `pair(old: Report, new: Report) -> tuple[list[tuple[PluginReport, PluginReport]], list[PluginReport]]` (by plugin name; a single plugin on each side pairs regardless of name); `apply_previous(report: Report, previous: Report, rules) -> Report` (adds compare() findings, re-scores with `score()`, appends `"<name>: no matching plugin in the previous scan"` to `errors` for unpaired new plugins).
- CLI: `scan … --previous TARGET_OR_REPORT`; `pluginspector diff OLD NEW [--platform] [output options] [gate options]` → a report whose findings are only the update findings and whose risk is scored from them.

- [ ] **Step 1: Write the failing tests**: `test_previous_from_report_json` (write an old report with `--format json`, rescan the new fixture with `--previous old.json` → UP1 present); `test_previous_from_target`; `test_diff_command_only_update_findings` (every rule id in UP*/CX5); `test_previous_mismatch` (non-report JSON → exit 2 and `not a pluginspector-report/1` on stderr; differently named single plugins still pair; two-vs-one plugin marketplace → error line for the unpaired one).
- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3:** implement; wire into `scan_target` after the scan (before `redact`).
- [ ] **Step 4: Run** the checkpoint.
- [ ] **Step 5: Commit** "Update risk: --previous and pluginspector diff".

### Task 4: Baselines

**Files:**
- Create: `python/src/pluginspector/baseline.py`
- Modify: `models.py` (`Finding.baseline: BaselineNote | None = None`), `scoring/score.py` and `exit.py` (baselined findings count for neither score nor gates), `report/terminal.py`, `report/markdown.py` (count "N accepted in the baseline"), `report/sarif.py` (`suppressions: [{kind: "external", justification: reason}]`), `cli.py`, `api.py`, `docs/cli.md`, schema
- Test: `python/tests/test_baseline.py`

**Interfaces:**
- File format (`.pluginspector-baseline.yaml`):
  ```yaml
  version: 1
  entries:
    - plugin: <plugin name>
      rule: HK4
      path: hooks/hooks.json
      fingerprint: 0123456789abcdef
      evidence_sha256: <hex of the finding's evidence, or null>
      reason: "<why it is accepted>"
      expires: 2027-06-30   # optional ISO date
  ```
- Produces: `class BaselineNote(BaseModel)`: `reason: str`, `expires: date | None`; `load_baseline(path: Path) -> Baseline` (raises `BaselineError(str)` with the file name on bad YAML / shape); `write_baseline(report: Report, reason: str, expires: date | None) -> str` (every active, non-inert finding); `apply_baseline(report: Report, baseline: Baseline, today: date) -> Report` (match: same plugin name and rule, and fingerprint equal or (path equal and evidence hash equal); expired entries are not applied and add `"baseline entry <rule> <path> expired on <date>"` to `errors`; re-score).
- CLI: `pluginspector baseline TARGET [--platform] [--output PATH (default .pluginspector-baseline.yaml)] --reason TEXT [--expires YYYY-MM-DD]`; `scan … --baseline PATH`.

- [ ] **Step 1: Write the failing tests**: `test_baseline_round_trip` (baseline a DO NOT INSTALL fixture, rescan with it → every finding has `baseline`, score 0, exit 0); `test_baseline_survives_line_shift` (insert a blank line at the top of the hook script → still matched); `test_baseline_problems` (bad YAML → exit 2 naming the file; expired entry → not applied + error line; other plugin's entry → ignored); `test_baseline_in_plugin_is_ignored` (a fixture that contains a baseline accepting its own findings, scanned without `--baseline` → findings active); `test_sarif_suppression`.
- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3:** implement.
- [ ] **Step 4: Run** the checkpoint (pydantic dumps `"baseline": null`: regenerate goldens with `PLUGINSPECTOR_UPDATE_GOLDEN=1` and check that is the only change).
- [ ] **Step 5: Commit** "Baselines: accept findings with a reason and an expiry".

### Task 5: Parallel scanning (`--jobs`)

**Files:**
- Modify: `engine.py` (recursive and marketplace work items go through one `_run_items()`; `ScanOptions.jobs: int = 1`), `cli.py` (`--jobs N`, 1–32), `docs/cli.md`
- Test: `python/tests/test_jobs.py`

**Interfaces:**
- Produces: `_run_items(items: list[WorkItem], scanner, jobs) -> list[PluginReport | str]` where `WorkItem = (root: Path, provenance: Provenance, entry: MarketplaceEntry | None)`; with `jobs > 1` a `ProcessPoolExecutor(mp_context=spawn)` runs a module-level `_scan_item(item, options) -> str` (PluginReport JSON); results keep input order.
- `--jobs > 1` with `--llm-provider` is a usage error: "--jobs runs the static scan only; use --jobs 1 with --llm-provider" (the LLM budget is per scan).

- [ ] **Step 1: Write the failing tests**: `test_jobs_same_report` (synthetic corpus folder scanned `--recursive` with `--jobs 1` and `--jobs 3` → identical JSON after dropping times); `test_jobs_with_llm_is_usage_error` (exit 2).
- [ ] **Step 2–4:** fail, implement, checkpoint.
- [ ] **Step 5: Commit** "Batch: --jobs N".

### Task 6: `pluginspector batch`

**Files:**
- Create: `python/src/pluginspector/batch.py`
- Modify: `cli.py`, `docs/cli.md`
- Test: `python/tests/test_batch.py`

**Interfaces:**
- CLI: `pluginspector batch LIST_FILE --output-dir DIR [--platform] [--jobs N] [scan options --recursive, --follow-sources, --online, --osv-db] [gate options]`. `LIST_FILE`: one target per line; blank lines and lines starting with `#` ignored.
- Produces in `DIR`: `<nnnn>-<slug>.json` per target (`nnnn` = 1-based line index zero-padded to 4, `slug` = target with `[^A-Za-z0-9._-]` → `_`, cut to 60), written to `.<name>.tmp` then renamed; `<nnnn>-<slug>.error.txt` when the scan errored; `summary.json` = `{"schema": "pluginspector-batch/1", "targets": [{"target", "report" | null, "error" | null, "exit_code", "verdicts": [..]}]}`.
- Resume: a target is skipped when its report file exists and parses as a `Report`.
- Exit code: the highest exit code over targets (2 > 1 > 0).

- [ ] **Step 1: Write the failing tests**: `test_batch_runs_list` (3 fixtures + a comment line → 3 reports and a summary with verdicts); `test_batch_resumes` (truncate one report, delete another, rerun → exactly those two rescanned: check mtimes of the others unchanged); `test_batch_exit_code` (a missing path → `.error.txt`, exit 2).
- [ ] **Step 2–4:** fail, implement (reuse Task 5's pool across targets), checkpoint.
- [ ] **Step 5: Commit** "Batch: pluginspector batch with resumable output".

### Task 7: MCP server

**Files:**
- Create: `python/src/pluginspector/mcp_server.py`
- Modify: `pyproject.toml` (extra `mcp = ["mcp>=2.4"]`, dev group adds it), `cli.py` (`mcp` command), `Makefile` and `.github/workflows/binaries.yml` (`--extra mcp`), `packaging/pyinstaller/pluginspector.spec` (`collect_all("mcp")` in the same try/except as anthropic), `docs/mcp.md` (new), `docs/README.md`
- Test: `python/tests/test_mcp_server.py`

**Interfaces:**
- Produces: `build_server() -> MCPServer` with three tools (read the installed SDK for the exact `MCPServer` / `Client` API before writing):
  - `scan_plugin(target: str, platforms: list[str] | None = None, previous: str | None = None) -> dict`: `{"safe_to_install": bool, "verdict", "score", "capability_card", "findings": [{"rule_id", "severity", "title", "message", "path", "line"}], "errors": [...]}` per plugin under `"plugins"`; `safe_to_install` is true only when every plugin's verdict is SAFE and there are no errors.
  - `inventory(clients: list[str] | None = None) -> dict`: same per-plugin shape for installed plugins.
  - `explain_rule(rule_id: str) -> dict`: the catalog entry, or `{"error": "unknown rule …"}`.
- CLI: `pluginspector mcp [--http HOST:PORT]`; missing extra → exit 2 with "install pluginspector[mcp]"; a non-loopback host → exit 2.

- [ ] **Step 1: Write the failing tests**: `test_tools_listed` (in-memory client lists exactly the three tools); `test_scan_plugin_tool` (a DO NOT INSTALL fixture → `safe_to_install` false, findings non-empty); `test_explain_rule_tool`; `test_http_must_be_loopback` (CliRunner `mcp --http 0.0.0.0:8000` → exit 2); `test_stdio_round_trip` (start `python -m pluginspector mcp` as a stdio subprocess through the SDK client, call `explain_rule("HK4")`).
- [ ] **Step 2–4:** fail, implement, checkpoint. Then `make binary` and a stdio smoke test of `dist/pluginspector mcp` (ledger the result).
- [ ] **Step 5: Commit** "MCP server: scan_plugin, inventory, explain_rule".

### Task 8: Report types package

**Files:**
- Create: `ts/packages/report-types/{package.json,index.d.ts,scripts/generate.mjs,test/drift.test.mjs,README.md}`
- Modify: `ts/package-lock.json`
- Test: `test/drift.test.mjs`

**Interfaces:**
- Produces: npm package `@pluginspector/report-types` (private: false, types only, `"types": "index.d.ts"`), exporting `Report`, `PluginReport`, `Finding`, `CapabilityCard`, `RiskAssessment`, `Severity`, `Verdict` generated by `json-schema-to-typescript` from `shared/schema/pluginspector-report.schema.json` (`bannerComment` says generated, do not edit).
- Scripts: `generate` writes `index.d.ts`; `test` regenerates in memory and fails when it differs from the file ("run npm run generate -w @pluginspector/report-types"); `build` is a no-op.

- [ ] **Step 1:** write `drift.test.mjs`; **Step 2:** run (FAIL: no file); **Step 3:** generate; **Step 4:** `make ts-test` green; **Step 5: Commit** "TypeScript report types generated from the schema".

### Task 9: GitHub Action

**Files:**
- Create: `ts/packages/action/{action.yml,package.json,tsconfig.json,tsconfig.test.json,src/main.ts,src/inputs.ts,src/github.ts,src/comment.ts,test/*.test.ts,dist/*.js,README.md}`
- Create: `.github/workflows/self-scan.yml` (uses `./ts/packages/action` with `binary:` from `uv run`, scans `plugin/` once Task 12 lands; before that, a synthetic SAFE fixture)
- Modify: `.github/workflows/ci.yml` (ts job: `git diff --exit-code -- ts/packages/action/dist` after build), `docs/ci.md`
- Test: `test/inputs.test.ts`, `test/comment.test.ts`, `test/main.test.ts`

**Interfaces:**
- `action.yml`: `runs: {using: node24, main: dist/main.js}`; inputs `target` (default `.`), `platform`, `fail-on` (default `high`), `fail-on-incomplete` (default `false`), `baseline`, `previous`, `args` (extra CLI args, split on whitespace), `version` (default: the action's package version), `binary` (path to an existing `pluginspector`; otherwise `npx --yes pluginspector@<version>`), `sarif` (default `pluginspector.sarif`), `upload-sarif` (default `true`), `comment` (default `true`), `token` (default `${{ github.token }}`); outputs `verdict`, `score`, `exit-code`, `sarif`, `report`.
- Produces: `buildArgs(inputs: Inputs, files: {sarif, json, markdown}) -> string[]`; `upsertComment(api: Api, repo, issue: number, body: string) -> Promise<"created" | "updated">` (finds the comment containing `<!-- pluginspector -->`); `uploadSarif(api, repo, sarifText, sha, ref) -> Promise<void>` (POST `/repos/{owner}/{repo}/code-scanning/sarifs` with gzip + base64); `run(env, deps) -> Promise<number>`.
- Behavior: the scan's exit code decides the step (0 pass; 1 fail "gate failed"; 2 fail "scan error"); upload and comment errors (any HTTP ≥ 400) are logged with `::warning::` and do not change the result; inputs are read from `INPUT_*` env, outputs written to `$GITHUB_OUTPUT`.

- [ ] **Step 1: Write the failing tests**: `buildArgs maps inputs` (all inputs → exact argv; `args` split; no shell); `upsertComment updates the marked comment` and `creates when none`; `comment and upload failures only warn` (fake fetch 403 → `run` returns the scan's exit code, a `::warning::` line logged); `markdown gets the marker`.
- [ ] **Step 2–4:** fail, implement, `make ts-test`; build and commit `dist/`.
- [ ] **Step 5: Commit** "GitHub Action".

### Task 10: GitLab CI template and pre-commit hook

**Files:**
- Create: `ci/gitlab/pluginspector.gitlab-ci.yml`, `.pre-commit-hooks.yaml`, `pyproject.toml` (repo root: a shim package `pluginspector-pre-commit` that depends on `pluginspector>=0.4`, no code)
- Modify: `docs/ci.md`
- Test: `python/tests/test_ci_templates.py`

**Interfaces:**
- GitLab template: job `pluginspector` (image `python:3.12-slim`, `pip install pluginspector==${PLUGINSPECTOR_VERSION}`, variables `PLUGINSPECTOR_TARGET` (`.`), `PLUGINSPECTOR_ARGS` (`--fail-on high`)), writes `pluginspector.json`, `pluginspector.sarif`, `pluginspector.md` as artifacts (`when: always`).
- pre-commit: hook id `pluginspector`, `language: python`, `entry: pluginspector scan`, `args: [".", "--fail-on", "high"]`, `pass_filenames: false`, `always_run: true`.

- [ ] **Step 1: Write the failing tests**: `test_gitlab_template_command_is_valid` (load YAML, take the `pluginspector scan` line from `script`, substitute variables, run it through `CliRunner` on a fixture → exit 0 or 1, the three report files written); `test_pre_commit_hook` (hook fields as above; `entry + args` run through `CliRunner` on a fixture is accepted); `test_root_shim_depends_on_current_minor`.
- [ ] **Step 2–4:** fail, implement, checkpoint (root `pyproject.toml` must not change how `uv`, `ruff` and `mypy` behave inside `python/`).
- [ ] **Step 5: Commit** "CI: GitLab template and pre-commit hook".

### Task 11: VS Code extension

**Files:**
- Create: `ts/packages/vscode/{package.json,tsconfig.json,tsconfig.test.json,src/extension.ts,src/sarif.ts,src/run.ts,src/codelens.ts,test/*.test.ts,README.md,CHANGELOG.md,LICENSE}`
- Modify: `ts/package-lock.json`, `docs/README.md` (link), `docs/vscode.md` (new)
- Test: `test/sarif.test.ts`, `test/run.test.ts`, `test/codelens.test.ts`

**Interfaces:**
- `package.json`: name `pluginspector-vscode`, publisher `pluginspector`, `engines.vscode: ^1.100.0`, `main: dist/extension.js`, activation on `onCommand:pluginspector.scan` and `workspaceContains:**/{hooks.json,.mcp.json,mcp.json,plugin.json,gemini-extension.json}`; command `pluginspector.scan` "PluginSpector: Scan this plugin"; settings `pluginspector.path` (default `pluginspector`), `pluginspector.platforms` (string, default empty), `pluginspector.scanOnSave` (default false); no runtime dependencies; `devDependencies`: `@types/vscode`, `@types/node`, `typescript`.
- Pure modules (no `vscode` import, unit-tested): `sarifToProblems(sarif: unknown, root: string) -> Problem[]` (`{file, line0, col0, endLine0, severity: "error" | "warning" | "info", message, ruleId}`; SARIF level `error` → error, `warning` → warning, `note`/none → info; lines converted from 1-based); `scanArgs(target, platforms) -> string[]` (`scan <target> --format sarif --report json=<tmp>`); `parseVerdict(reportJson) -> {verdict, score} | null`; `lensesFor(fileName, problems) -> {line0, title}[]` (one lens at line 0 of `hooks.json` / `mcp.json` / `.mcp.json`: "PluginSpector: N findings" or "PluginSpector: no findings").
- `extension.ts` wires them: `execFile` (no shell) with the configured path; DiagnosticCollection; CodeLensProvider; status bar item `$(shield) <VERDICT> <score>`; a missing binary shows one error message with the install command.

- [ ] **Step 1: Write the failing tests** for the four pure functions (including a SARIF result with no region → line 0, and invalid JSON → `[]`).
- [ ] **Step 2–4:** fail, implement, `make ts-test`; then `npx @vscode/vsce package` once locally (ledger the result; vsce needs Node ≥ 22, not a CI step).
- [ ] **Step 5: Commit** "VS Code extension".

### Task 12: PluginSpector as a plugin

**Files:**
- Create: `plugin/.claude-plugin/plugin.json`, `plugin/plugin.json` (portable: Bob, Codex, Copilot), `plugin/.codex-plugin/plugin.json` if the Codex profile needs it, `plugin/gemini-extension.json`, `plugin/.mcp.json` / `plugin/mcp.json` (as each profile expects), `plugin/skills/plugin-inspector/SKILL.md`, `plugin/commands/inspect-plugin.md` (+ `plugin/commands/inspect-plugin.toml` for Gemini), `plugin/README.md`
- Modify: `.github/workflows/self-scan.yml` (scan `plugin/` with `--platform claude,bob,codex,copilot,gemini --fail-on low`), `docs/README.md`
- Test: `python/tests/test_self_plugin.py`

**Interfaces:**
- The MCP server entry runs `npx -y pluginspector@0.4.0 mcp` (pinned, so MC1 does not apply); the skill tells the agent to call `scan_plugin` before installing any plugin and to show the verdict and capability card; the command takes the plugin path or URL as its argument.

- [ ] **Step 1: Write the failing test** `test_self_plugin_safe_everywhere`: `scan("plugin", platforms=all five)` → one plugin, verdict SAFE, score ≤ 10, no CX3, every client loads the skill, the command and the MCP server (`loaded_by` has all five); `test_self_plugin_version_matches` (the pinned `pluginspector@X` equals `__version__`).
- [ ] **Step 2–4:** fail, build the plugin, checkpoint.
- [ ] **Step 5: Commit** "PluginSpector as a plugin for all five clients".

### Task 13: Marketplace intake recipe

**Files:**
- Create: `examples/marketplace-intake/README.md` (the recipe), `examples/marketplace-intake/workflow.yml` (copy-ready GitHub workflow using the Action: `--fail-on high --fail-on-incomplete`, store the approved report as an artifact / in `approved/<plugin>.json`, `--previous approved/<plugin>.json` on the next PR), `examples/marketplace-intake/sample/` (a marketplace with two plugins, v1 and a v2 that adds a hook)
- Modify: `docs/ci.md` (link)
- Test: `python/tests/e2e/test_intake_recipe.py`

- [ ] **Step 1: Write the failing test** `test_intake_gate`: run the recipe's commands through `CliRunner`: v1 passes the gate (exit 0) and its JSON is stored; v2 with `--previous` the stored report → exit 1 with UP1; v2 with a baseline that accepts UP1 → exit 0.
- [ ] **Step 2–4:** fail, write the sample and the recipe, checkpoint.
- [ ] **Step 5: Commit** "Marketplace intake recipe".

### Task 14: Docs, parity, version 0.4.0

**Files:**
- Create: `docs/parity.md` (the §5.3 checklist with where each row is implemented and how to use it)
- Modify: `README.md`, `docs/README.md`, `docs/cli.md`, `docs/architecture.md`, `docs/limitations.md`, `CHANGELOG.md` (0.4.0), version 0.4.0 everywhere Plan 4 bumped it (+ new `ts/packages/*/package.json`, `plugin/` pins), roadmap Plan 5 row → "written"
- Test: `python/tests/test_versions.py` (extended to the new packages and `plugin/`)

- [ ] **Step 1:** extend `test_versions.py` to the new version files; run (FAIL).
- [ ] **Step 2:** bump, write the docs.
- [ ] **Step 3:** checkpoint + `make ts-test` + `make corpus-test` + `make precision` (static results identical to main).
- [ ] **Step 4: Commit** "PluginSpector 0.4.0: workflow features".

## Closing checks

- Every parity row marked phase 5 in `docs/PLAN.md` §5.3 has a line in `docs/parity.md` pointing at working code.
- `python -m pluginspector mcp` answers `explain_rule` over stdio; the binary built with `make binary` does too.
- The self-scan workflow passes on the PR.
