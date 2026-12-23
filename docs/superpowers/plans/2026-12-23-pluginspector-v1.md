# PluginSpector Hardening and v1.0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Harden PluginSpector (fuzzing, performance budgets) and finish everything a v1.0 release needs: the HTML and AI-BOM reports, a docs site, published benchmarks, a container image, a Homebrew formula, signed artifacts with SBOMs for every channel, a reproducible-build check, and a v1.0 release checklist. When this plan is done, the only remaining step is the maintainer's tag.

**Architecture:**
- Parser fuzzing has one shared module of targets, `python/tests/fuzz/targets.py`. Hypothesis properties in the normal test suite and atheris harnesses in a scheduled workflow both call it.
- The two new formats are pure functions of the `Report` model, `to_html` and `to_aibom`, wired into the existing `--format` / `--report` machinery.
- Distribution lives in the release workflow and in `packaging/`:
  - every publish job has its own deployment environment;
  - every job that needs a secret skips cleanly when the secret is unset.

**Tech Stack:** Python 3.12, Hypothesis, atheris (Linux CI only), MkDocs Material, CycloneDX 1.6 JSON (validated in tests with `cyclonedx-python-lib`), Docker/OCI (`python:3.12-slim`), Homebrew Ruby formula, GitHub Actions (attest-build-provenance, cosign, deploy-pages).

**Spec:** `docs/PLAN.md` (§5.3 parity rows for phase 6, §7 Outputs, §8.6 Docker image, §9 Security of the scanner, §10 Testing and quality bar, §12 Open source, §13 phase 6).

## Global Constraints

- The scanner never executes scanned content. Fuzz targets, benchmarks and the image smoke test only parse.
- "Parsers are fuzzed (Hypothesis + atheris) for JSON, YAML (safe loader only), TOML, frontmatter, archives."
- "Performance: 100-file plugin in < 5 s without LLM; `inventory` of 50 installed plugins in < 60 s."
- "Docker image: `python:3.12-slim`, non-root, read-only root fs, no network unless `--inspect-dependencies` / LLM."
- "HTML (later): single-file report for marketplace reviewers." Single file means no external resources and no scripts.
- "AI-BOM (later): CycloneDX listing of components, MCP servers, dependencies and hashes."
- "Supply chain of PluginSpector itself: PyPI trusted publishing, Sigstore-signed releases and images, SBOM per release, pinned lockfile, reproducible builds; it scans itself in CI."
- "Docs site: GitHub Pages: quick start, one page per rule (what, why, how to fix, examples), one page per client format, CI recipes." The site lives at `pluginspector.github.io` until the `pluginspector.dev` domain is bought.
- "Benchmarks published per release: detection rate, FP rate, scan time."
- Publishing, tagging and releasing are the maintainer's steps. Workflows may publish only from a tag, through a deployment environment with a required reviewer. Nothing in this plan pushes to a registry from a PR or a branch.
- Every `uses:` in a workflow is pinned by full commit SHA with a version comment (existing practice).
- No vendor branding. The five clients are listed alphabetically or in one table.
- Commits use `git -c user.name=nach-os -c user.email=35916341+nach-os@users.noreply.github.com commit`, with no Claude trailer.

## Review Focus

1. **Hostile strings in the HTML report.**
   - Input: a plugin name, finding message, MCP URL or hook command containing `</script>`, `"><img onerror=…>`, `javascript:` or `{{…}}`.
   - Expected: inert text. The page has no `<script>` element, a CSP `default-src 'none'`, and no `href` or `src` attribute from plugin data.
   - Test: Task 3 `test_html_escapes_plugin_data`.
2. **AI-BOM for odd dependencies.**
   - Input: a git or url dependency with no version, an npm scoped name (`@scope/pkg`), or an integrity string that is not sha256 (sha512 SRI).
   - Expected: the BOM still validates. A purl is emitted only when name and version are known; the hash algorithm is mapped correctly or the hash is omitted.
   - Test: Task 4 `test_aibom_odd_dependencies`.
3. **Fuzzed archive members.**
   - Input: member names with `../`, absolute paths, drive letters, NUL bytes, or symlinks pointing out of the tree.
   - Expected: no write outside `dest`, and no exception other than `IngestError`.
   - Test: Task 1 `test_archive_extraction_stays_inside`.
4. **The container on a read-only root with no network.**
   - Condition: `--read-only --network none` with the plugin mounted read-only.
   - Expected: the scan completes. Temporary files go to a tmpfs `/tmp`, and a missing cache dir is not an error.
   - Test: Task 7 `test_image_scans_read_only` (container marker) and the release smoke step.
5. **Release jobs with a secret unset.**
   - Condition: `VSCE_PAT`, `OVSX_PAT`, `HOMEBREW_TAP_TOKEN` or `ACTION_REPO_TOKEN` missing.
   - Expected: that job logs a notice and succeeds without publishing; other channels are unaffected.
   - Test: Task 9 `test_optional_publish_jobs_skip_without_secret`.

---

### Task 1: Parser fuzzing (Hypothesis + atheris)

**Files:**
- Create: `python/tests/fuzz/__init__.py`, `python/tests/fuzz/targets.py`, `python/tests/fuzz/test_properties.py`, `python/tests/fuzz/atheris_main.py`, `python/tests/fuzz/seeds/<target>/*` (2-4 small seed files per target, copied from existing fixtures)
- Create: `.github/workflows/fuzz.yml`
- Modify: `python/pyproject.toml` (dev group `hypothesis>=6.150`), `python/tests/conftest.py` (Hypothesis profiles), `Makefile` (`fuzz` target)

**Interfaces:**
- Produces:
  - `targets.TARGETS: dict[str, Callable[[bytes], None]]`, with keys `jsonc`, `yaml`, `toml_command`, `frontmatter`, `hooks`, `mcp`, `manifest`, `zip`, `tar`.
  - Each target decodes the bytes, calls the real parser, and lets only that parser's declared errors through:
    - `jsonc`, `toml_command` and `yaml` declare `ValueError`;
    - `frontmatter` declares nothing (it must never raise);
    - `hooks` and `mcp` return issues and never raise;
    - `manifest` declares `ValueError`;
    - archives declare `IngestError`.
  - Any other exception propagates; that is a finding.
- `hooks` and `mcp` feed `loads_jsonc(text)` output into `parse_hooks` / `parse_mcp` when it parses.

- [ ] **Step 1: Write the property tests** in `test_properties.py`:
  - `test_target_never_raises_undeclared[<name>]`, parametrized over `TARGETS`, with `@given(st.binary(max_size=4096))`.
  - `test_jsonc_roundtrips_json`: `@given(json_values)`, where `json_values` is a recursive strategy of None, bools, ints, finite floats, text, lists and dicts of text keys. `loads_jsonc(json.dumps(v)) == v`.
  - `test_jsonc_ignores_comments`: inserting `// c\n` and `/* c */` between tokens of `json.dumps(v)` gives the same value.
  - `test_yaml_rejects_tags`: any document containing `!!python/object` raises `ValueError` and constructs nothing.
  - `test_archive_extraction_stays_inside`, Hypothesis-built zip and tar archives:
    - member names drawn from `["a.md", "../x", "/abs", "C:/x", "a/../../x", "a\x00b", "ok/b.json"]` plus random text;
    - tar members can also be symlinks or hardlinks to `../../outside`.
    - After `extract_archive(archive, dest, IngestLimits())`, either `IngestError` was raised, or every path under `dest` resolves inside `dest` and nothing exists at `tmp/outside`.
- [ ] **Step 2: Run** `cd python && uv run pytest tests/fuzz -q`. Expected: ImportError (no `targets` module).
- [ ] **Step 3: Implement `targets.py`.** Register the profiles in `tests/conftest.py`:
  - `settings.register_profile("default", max_examples=60, deadline=None)`;
  - `register_profile("fuzz", max_examples=5000, deadline=None)`;
  - `settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "default"))`.
- [ ] **Step 4: Run** `uv run pytest tests/fuzz -q`. Expected: PASS. Any real crash is a parser bug: fix it test-first in the parser and ledger it.
- [ ] **Step 5: Write the atheris entry point and its test.**
  - `atheris_main.py TARGET [atheris args]` calls `atheris.Setup(sys.argv, TARGETS[name])` then `atheris.Fuzz()`; `import atheris` happens only inside `main()`.
  - Add `test_seeds_run_through_targets`: every file under `seeds/<target>/` passes through `TARGETS[target]` without an undeclared exception, and every target has at least two seeds.
- [ ] **Step 6: Add `.github/workflows/fuzz.yml`.**
  - Triggers: `schedule` weekly (`17 3 * * 1`) and `workflow_dispatch`.
  - Runs on ubuntu-24.04, Python 3.12, with a matrix over the 9 targets.
  - Steps: `uv sync`, then `uv run --with 'atheris>=3.1' python tests/fuzz/atheris_main.py $T tests/fuzz/seeds/$T -max_total_time=120 -rss_limit_mb=2048`.
  - Crash files are uploaded as an artifact on failure.
  - Then: Makefile `fuzz:` runs `HYPOTHESIS_PROFILE=fuzz uv run pytest tests/fuzz -q`.
- [ ] **Step 7: Run** the checkpoint: pytest, ruff, mypy and docs-check. Expected: green. Also run `make fuzz` once locally; Expected: PASS.
- [ ] **Step 8: Commit** "Fuzzing: Hypothesis properties and atheris harnesses for every parser".

### Task 2: Performance budgets

**Files:**
- Create: `python/tests/perf/__init__.py`, `python/tests/perf/test_budgets.py`
- Modify: `python/pyproject.toml` (marker `perf: performance budgets (make perf)`, deselected in `addopts`), `Makefile` (`perf` target), `.github/workflows/ci.yml` (step `make perf` in the ubuntu python job only)

**Interfaces:**
- Consumes: `scan_target`, `ScanOptions`; `api.inventory(clients, project=, home=)`; the `make_home`-style helper used by the inventory tests (reuse it, don't copy it).

- [ ] **Step 1: Write the tests.**
  - `test_100_file_plugin_under_5s`: build a Claude plugin of exactly 100 files in tmp:
    - 30 `skills/s<i>/SKILL.md` with frontmatter and ~2 KB of prose;
    - 20 `commands/c<i>.md`;
    - 20 `scripts/t<i>.py` (~60 lines of benign code: imports, functions, a subprocess call with a literal list);
    - 15 `scripts/t<i>.js`;
    - 12 `scripts/t<i>.sh`;
    - plus `hooks/hooks.json` with 3 hooks running those scripts, `.mcp.json` with 2 servers, and `.claude-plugin/plugin.json`.
    - Warm up once with a 1-file plugin, so imports and rule loading are excluded.
    - Then `time.perf_counter()` around `scan_target(str(root), ScanOptions())`; assert `< 5.0`. The message prints the elapsed time.
  - `test_inventory_of_50_plugins_under_60s`:
    - 50 installed plugins under a fake home, spread across the five clients (10 each), each a copy of a 10-file variant of the plugin above.
    - Assert `inventory(None, project=project, home=home)` takes `< 60.0` s and `len(report.plugins) == 50`.
- [ ] **Step 2: Run** `uv run pytest -m perf -q`. Expected: FAIL at collection (marker not registered → error with `--strict-markers`), or the budgets pass. Record which. If they pass at once, the budgets already hold: ledger "perf: budgets met before any change (x.xs / y.ys)".
- [ ] **Step 3: Register the marker and add the targets.**
  - Marker plus the `addopts` deselect: `not perf`.
  - Makefile `perf:` runs `cd python && uv run pytest -m perf -q`.
  - In the CI ubuntu python job, add a step `make perf` (not on Windows: shared runners are too noisy for a wall-clock budget).
- [ ] **Step 4: Run** `make perf`. Expected: PASS, with times printed via `-rA`. If over budget, profile (`python -X importtime`, cProfile) and fix the hot spot test-first; ledger it.
- [ ] **Step 5: Commit** "Performance budgets: 100-file plugin < 5 s, inventory of 50 < 60 s".

### Task 3: HTML report

**Files:**
- Create: `python/src/pluginspector/report/html.py`, `python/tests/report/test_html.py`, `python/tests/golden/<case>.html` (one golden per existing golden case)
- Modify: `python/src/pluginspector/cli.py` (`FORMATS` and `_TEXT_FORMATS` gain `html`), `docs/reports.md`, `docs/cli.md`, `docs/parity.md` (HTML row: done)

**Interfaces:**
- Produces:
  - `to_html(report: Report) -> str`: one self-contained HTML5 document;
  - CLI `--format html` and `--report html=PATH`.

Design is the executor's call under the frontend-design skill (invoke it before writing CSS). The content and these rules are fixed:
- Audience and purpose: a marketplace reviewer deciding whether to accept a plugin.
- Per plugin, in this order:
  1. name, version and verdict;
  2. score with its reasons;
  3. the capability card: what runs without asking, network hosts, files written, secrets read, MCP servers, per client;
  4. completeness;
  5. findings grouped by component, worst first. Each shows rule id, severity, title, message, path:line and a link-free rule reference;
  6. inert and baselined findings in a closed `<details>`;
  7. dependencies line.
- Then report-level errors, then a footer with the PluginSpector version and the scan time.
- `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">`.
- No `<script>`, no external URL anywhere in the markup.
- Every plugin-derived string goes through `html.escape(s, quote=True)` after the report's own `clean()`.
- Plugin data never appears in an attribute other than `id`; ids are slugified with `[^a-z0-9-]` replaced by `-`.
- Works printed (a print stylesheet) and with `prefers-color-scheme: dark`. Severity is shown by text as well as colour.

- [ ] **Step 1: Write the tests.**
  - `test_html_escapes_plugin_data`: a report whose plugin name, a finding message, an MCP url and a hook command are each `</script><img src=x onerror=alert(1)>"'javascript:{{7*7}}`.
    - Assert `"<script" not in out.lower()` and `"<img" not in out`.
    - Assert `"onerror=" not in out` outside escaped text: parse with `html.parser`, collect every attribute and assert none contains `onerror` or `javascript:`.
    - Assert the escaped form `&lt;/script&gt;` is present.
  - `test_html_is_self_contained`: no `http://` or `https://` in any `href`, `src` or `url(` (collected via `html.parser`), and the CSP meta is present and first in `<head>`.
  - `test_html_sections_in_order`: for a fixture with findings, the index of the verdict < card < findings < footer.
  - `test_html_golden[<case>]`: matches `tests/golden/<case>.html`, regenerated with the existing golden-update switch.
  - `test_cli_report_html`: `scan --report html=out.html` writes a file starting with `<!DOCTYPE html>`.
- [ ] **Step 2: Run.** Expected: ImportError.
- [ ] **Step 3: Implement `to_html`** with string building and `html.escape`; no template engine dependency. Wire it into the CLI.
- [ ] **Step 4: Run** the tests, then write the goldens and inspect one in a browser. Take a screenshot if the environment allows, and critique it per the frontend-design skill. Expected: PASS.
- [ ] **Step 5: Update the docs** (`reports.md` gets an HTML section; `cli.md` formats list; `parity.md`), then run `make docs-check` and the checkpoint. Expected: green.
- [ ] **Step 6: Commit** "HTML report: single file for marketplace reviewers".

### Task 4: CycloneDX AI-BOM

**Files:**
- Create: `python/src/pluginspector/report/aibom.py`, `python/tests/report/test_aibom.py`, `python/tests/golden/<case>.cdx.json`
- Modify: `python/src/pluginspector/cli.py` (format `aibom`), `python/pyproject.toml` (dev group `cyclonedx-python-lib[json-validation]>=11`), `docs/reports.md`, `docs/cli.md`, `docs/parity.md`

**Interfaces:**
- Produces: `to_aibom(report: Report) -> str`, CycloneDX 1.6 JSON; CLI `--format aibom`, `--report aibom=PATH`.

Mapping (fixed):
- **Top level:**
  - `bomFormat: "CycloneDX"`, `specVersion: "1.6"`, `version: 1`;
  - `serialNumber: "urn:uuid:" + uuid5(NAMESPACE_URL, "pluginspector:" + sha256 of the JSON report)`, so the same report gives the same BOM;
  - `metadata.timestamp` = report scan time;
  - `metadata.tools.components = [{type: "application", name: "pluginspector", version}]`.
- **One plugin:** it is `metadata.component`. **Several:** each is a top-level component, and `metadata.component` is the scan target, `{type: "application", name: target}`.
- **A plugin** is `{type: "application", bom-ref: "plugin:<name>", name, version?, properties: [pluginspector:verdict, pluginspector:score, pluginspector:platforms]}`.
- **Its plugin components** (skills, commands, agents, hooks, modes, LSP servers, apps) are nested `components` of `type: "file"`:
  - `bom-ref: "component:<plugin>:<id>"`, `name`;
  - `properties: [pluginspector:kind, pluginspector:path]`;
  - the file's `hashes: [{alg: "SHA-256", content}]` when its `FileEntry` has sha256.
- **Every scanned file** with a sha256 that no component covers is a nested `type: "file"` component with its hash.
- **MCP servers** are `services`:
  - `{bom-ref: "mcp:<plugin>:<name>", name, endpoints: [url] when url, properties: [pluginspector:transport, pluginspector:command, pluginspector:pinned]}`;
  - args go in a `pluginspector:args` property, after redaction as in the JSON report.
- **Dependencies** are `type: "library"` components:
  - `purl` only when name and version are known: `pkg:npm/%40scope/name@v` (scope percent-encoded), or `pkg:pypi/<normalized-name>@v`;
  - `hashes` from integrity: `sha256:<hex>` → SHA-256; SRI `sha512-<b64>` → SHA-512 hex; anything else is omitted;
  - `externalReferences` of type `vcs` for git sources and `distribution` for url sources;
  - `scope: "excluded"` when `dev`.
- **The `dependencies` graph:** each plugin `dependsOn` its direct libraries and services.

- [ ] **Step 1: Write the tests.**
  - `test_aibom_validates[<case>]`: for each golden case, `JsonStrictValidator(SchemaVersion.V1_6).validate_str(out) is None`.
  - `test_aibom_lists_components_services_dependencies`: the claude-basic-style fixture with an MCP server and a package.json:
    - one service per MCP server;
    - libraries with purls;
    - component hashes equal the report's FileEntry sha256.
  - `test_aibom_odd_dependencies`:
    - a git dependency with no version has no purl and a `vcs` reference;
    - `@scope/pkg@1.0.0` gives `pkg:npm/%40scope/pkg@1.0.0`;
    - a sha512 SRI becomes 128 hex chars, and an `md5-…` integrity gives no hash;
    - it still validates.
  - `test_aibom_is_deterministic`: two calls on the same report are byte-identical.
  - `test_aibom_golden[<case>]`.
- [ ] **Step 2: Run.** Expected: ImportError.
- [ ] **Step 3: Implement it**, then wire the CLI.
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Update the docs.** Check the existing release SBOM (`uv export --format cyclonedx1.5`, the tool's own dependencies) against the AI-BOM (the scanned plugin's content), and state the difference in `reports.md`. Then run the checkpoint. Expected: green.
- [ ] **Step 6: Commit** "AI-BOM: CycloneDX 1.6 listing of components, MCP servers, dependencies and hashes".

### Task 5: Docs site

**Files:**
- Create: `mkdocs.yml` (repo root), `docs/hooks/repo_links.py`, `.github/workflows/pages.yml`, `python/tests/test_docs_site.py`
- Modify: `python/pyproject.toml` (new dependency group `docs = ["mkdocs-material>=9.6,<10"]`; `uv.lock`), `Makefile` (`site` target), `.github/workflows/ci.yml` (job `docs`: `make site`; not a required check), `docs/README.md` (it is the site's home page), `CONTRIBUTING.md` (how to preview the site)

**Interfaces:**
- Produces: `repo_links.rewrite(markdown: str, page_path: str) -> str`, plus the MkDocs hook `on_page_markdown(markdown, page, **kw)` that calls it.
- Relative links that leave `docs/` (`../CHANGELOG.md`, `../RELEASING.md`, `../CONTRIBUTING.md`, `../examples/...`, `../ts/...`) become `https://github.com/pluginspector/pluginspector/blob/main/<repo path>`. Links inside `docs/` are untouched.

Config (fixed):
- `site_name: PluginSpector`, `site_url: https://pluginspector.github.io/`, `repo_url: https://github.com/pluginspector/pluginspector`, `docs_dir: docs`;
- `exclude_docs: superpowers/` and `hooks/`;
- `theme: material` with light/dark palette toggle, search, `navigation.sections`, and no Google Fonts (`font: false`, privacy);
- `hooks: [docs/hooks/repo_links.py]`;
- `validation: {links: {not_found: warn, anchors: warn}}`, built with `--strict`.
- Nav, in this order:
  - Home: `README.md`
  - Getting started
  - CLI
  - Reports
  - Running in CI
  - VS Code
  - MCP server
  - LLM review
  - Feature checklist
  - Benchmarks (Task 6 creates the page; add the nav entry in Task 6)
  - Limits and threat model
  - Clients (`clients/README.md` and each client page)
  - Rules (`rules/README.md`; rule pages are reachable from it and not listed one by one in the nav)
  - Contributing: architecture, writing rules, adding a client
  - Design spec: `PLAN.md`
- `pages.yml`:
  - triggers: `push: tags: ["v*"]` and `workflow_dispatch`;
  - permissions `pages: write`, `id-token: write`;
  - environment `github-pages`;
  - steps: checkout, setup-uv, `uv sync --group docs`, `make site`, `actions/upload-pages-artifact`, `actions/deploy-pages` (all pinned by SHA).
  - No deploy on push to main: the site follows releases.

- [ ] **Step 1: Write the tests** (`test_docs_site.py`):
  - `test_rewrite_links_leaving_docs`: `rewrite("[c](../CHANGELOG.md)", "README.md")` → the GitHub blob URL; `rewrite("[r](rules/HK4.md)", "README.md")` is unchanged; a link from `clients/claude.md` to `../../RELEASING.md` resolves correctly.
  - `test_nav_covers_every_page`: every `docs/**/*.md` outside `superpowers/`, `hooks/`, `rules/` and `clients/` is in `mkdocs.yml` nav; every nav file exists. Load the nav with a YAML loader that ignores `!!python/name` tags, or read only `nav`.
  - `test_pages_workflow_deploys_only_from_tags`: `on` has only `push.tags` and `workflow_dispatch`.
- [ ] **Step 2: Run.** Expected: FAIL (no hook module, no mkdocs.yml).
- [ ] **Step 3: Implement** the hook, `mkdocs.yml`, the `site` target (`uv run --group docs mkdocs build --strict -f ../mkdocs.yml -d ../build/site` from `python/`), the CI job and `pages.yml`.
- [ ] **Step 4: Run** the tests, then `make site`. Expected: PASS, and the site builds with zero warnings. Open `build/site/index.html` and one rule page to check navigation and search.
- [ ] **Step 5: Run** the checkpoint. Expected: green.
- [ ] **Step 6: Commit** "Docs site: MkDocs Material, deployed to GitHub Pages from release tags".

### Task 6: Benchmarks

**Files:**
- Create: `scripts/benchmark.py`, `python/tests/corpus/synthetic/materialize.py`, `python/tests/test_benchmark.py`, `docs/benchmarks.md` (generated, committed)
- Modify: `python/tests/e2e/test_synthetic_corpus.py` (import `materialize` and `problems` instead of its private copies), `Makefile` (`benchmark`), `.github/workflows/release.yml` (job `benchmarks`), `mkdocs.yml` (nav entry), `docs/README.md` (link)

**Interfaces:**
- Produces:
  - `materialize.cases() -> list[tuple[str, str]]`;
  - `materialize.prepare(name: str, dest: Path) -> Path` (copies the attack and runs its generator);
  - `materialize.problems(name: str, report: Report) -> list[str]` (moved from the test unchanged);
  - `materialize.options_for(name: str, platform: str) -> ScanOptions`.
  - `scripts/benchmark.py [--public-root DIR] [--json OUT] [--markdown OUT]` writes:
    - `{schema: "pluginspector-benchmarks/1", version, detection: {cases, detected, rate}, injection: {cases, never_safe}, false_positives: {plugins, do_not_install, rate} | null, scan_time: {median_s, p95_s, plugins, budget_100_files_s}}`;
    - a Markdown page with the same numbers and the date and commit they came from.
  - `false_positives` is `null`, and the page says "public corpus not fetched", when `--public-root` is missing or empty.

- [ ] **Step 1: Write the tests.**
  - `test_benchmark_without_public_corpus` (tmp outputs): JSON schema key, `detection.rate == 1.0`, `injection.never_safe is True`, `false_positives is None`, `scan_time.plugins > 0`; the Markdown contains "Detection rate" and "100%".
  - `test_committed_benchmarks_page_is_generated`: `docs/benchmarks.md` starts with the generated header comment `<!-- generated by scripts/benchmark.py -->`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Move the helpers** into `materialize.py`, then run the synthetic corpus test. Expected: unchanged pass count.
- [ ] **Step 4: Implement `benchmark.py`.**
  - Injection numbers reuse the injection corpus `expected.yaml` the same way its test does.
  - Scan time covers the synthetic corpus, plus the public corpus when present, plus one run of Task 2's 100-file plugin (import its builder).
  - Makefile `benchmark:` runs `cd python && uv run python ../scripts/benchmark.py --public-root tests/corpus/.cache --json ../build/benchmarks.json --markdown ../docs/benchmarks.md`.
- [ ] **Step 5: Run** the tests, then `make corpus && make benchmark`. Expected: PASS. Then commit the generated `docs/benchmarks.md` with the real public-corpus numbers.
- [ ] **Step 6: Add the release job `benchmarks`.**
  - It needs `github-release`; steps: `make corpus`, `make benchmark`, then `gh release upload` of `benchmarks.json` and `benchmarks.md`.
  - Add the nav entry and the docs link, then run the checkpoint. Expected: green.
- [ ] **Step 7: Commit** "Benchmarks: detection rate, false-positive rate and scan time, per release".

### Task 7: Container image (GHCR)

**Files:**
- Create: `packaging/docker/Dockerfile`, `.dockerignore`, `python/tests/test_container.py`
- Modify: `Makefile` (`image`), `.github/workflows/release.yml` (job `image`), `python/pyproject.toml` (marker `container`, deselected), `docs/getting-started.md` (Docker install section), `docs/ci.md` (container usage), `docs/parity.md` (Docker row: done), `README.md` (install line)

**Interfaces:**
- Produces:
  - image `ghcr.io/pluginspector/pluginspector:<version>` and `:latest`;
  - `ENTRYPOINT ["pluginspector"]`, `WORKDIR /scan`;
  - usage `docker run --rm --read-only --network none -v "$PWD:/scan:ro" ghcr.io/pluginspector/pluginspector:<v> scan /scan`.

Dockerfile (fixed):
- Two stages:
  - `FROM python:3.12-slim@sha256:<digest> AS build`: install uv from `ghcr.io/astral-sh/uv:<version>@sha256:<digest>` (copy the binary), then `uv build --wheel`.
  - Runtime `FROM python:3.12-slim@sha256:<same digest>`: `pip install --no-cache-dir /tmp/pluginspector-*.whl[mcp]`, then remove the wheel.
- `ENV PYTHONDONTWRITEBYTECODE=1 PLUGINSPECTOR_CACHE_DIR=/tmp/pluginspector-cache`.
- `USER 10001:10001`, OCI labels (`org.opencontainers.image.source`, `.licenses=Apache-2.0`, `.version`).
- Look up the digests at execution time (`podman pull`, `podman inspect --format '{{.Digest}}'`, or the registry API) and ledger them.
- If `PLUGINSPECTOR_CACHE_DIR` does not exist as an env override in `engine.cache_dir()`, add it test-first. A cache dir that cannot be created must not fail a scan that does not need it.

- [ ] **Step 1: Write the tests.**
  - Static (always run), `test_dockerfile_rules`:
    - every `FROM` is pinned by `@sha256:`;
    - the final stage has `USER` with a non-zero numeric uid;
    - no `ADD http`;
    - `ENTRYPOINT ["pluginspector"]`;
    - the base is `python:3.12-slim`.
  - `test_cache_dir_env_override`: with `PLUGINSPECTOR_CACHE_DIR` set, `cache_dir()` returns it.
  - `test_scan_survives_unwritable_cache`: `PLUGINSPECTOR_CACHE_DIR` points under a read-only directory, and a plain local scan still succeeds.
  - Marker `container` (skipped unless `docker` or `podman` is on PATH), `test_image_scans_read_only`:
    - build the image;
    - run with `--read-only --network none --tmpfs /tmp -v <plugin/>:/scan:ro … scan /scan --format json`;
    - exit 0, verdict SAFE;
    - `id -u` inside the container is not 0.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** the Dockerfile, `.dockerignore` (everything except `python/`, `shared/`, `signatures/`, `data/`, `LICENSE` and `README.md`, as the build needs) and `make image` (`$(CONTAINER) build -f packaging/docker/Dockerfile -t pluginspector:dev .`, with `CONTAINER ?= docker`).
- [ ] **Step 4: Run** the static tests, then `make image CONTAINER=podman` and `uv run pytest -m container -q`. Expected: PASS.
- [ ] **Step 5: Add the release job `image`.**
  - Settings: needs `[versions, python]`; `environment: ghcr`; permissions `packages: write`, `id-token: write`, `attestations: write`, `contents: read`.
  - Build with buildx for `linux/amd64,linux/arm64`, `--sbom=true --provenance=mode=max`.
  - Smoke-test the amd64 image with `--read-only --network none` on the repository's `plugin/`, expecting SAFE, then push.
  - Sign with `cosign sign --yes ghcr.io/…@<digest>` (keyless) and run `actions/attest-build-provenance` with `push-to-registry: true`.
  - All actions pinned by SHA.
- [ ] **Step 6: Update the docs**, then run the checkpoint. Expected: green.
- [ ] **Step 7: Commit** "Container image: non-root, read-only root, signed, on GHCR".

### Task 8: Homebrew formula

**Files:**
- Create: `scripts/gen_homebrew.py`, `python/tests/test_homebrew.py`, `packaging/homebrew/README.md`
- Modify: `.github/workflows/release.yml` (job `homebrew`), `docs/getting-started.md` (brew install), `RELEASING.md` (tap setup)

**Interfaces:**
- Produces: `gen_homebrew.formula(version: str, sdist_url: str, sdist_sha256: str, lock: dict) -> str`, plus a CLI with `--version`, `--sdist-url`, `--sdist-sha256`, `--lock python/uv.lock` and `--out`.
- The formula is `class Pluginspector < Formula`:
  - `include Language::Python::Virtualenv`, `desc`, `homepage "https://github.com/pluginspector/pluginspector"`, `url`, `sha256`, `license "Apache-2.0"`;
  - `depends_on "python@3.12"`, plus `depends_on "rust" => :build` (pydantic-core and rpds-py) and `depends_on "cmake" => :build` when a tree-sitter sdist needs it;
  - one `resource` block per runtime dependency in `uv.lock` (no dev group, no extras), with its sdist URL and sha256 as recorded in the lock, sorted by name;
  - `def install; virtualenv_install_with_resources; end`;
  - `test do` asserts `shell_output("#{bin}/pluginspector --version")` includes the version, and that a scan of a 1-file skill written in the test exits 0.

- [ ] **Step 1: Write the tests.**
  - `test_formula_from_lock`: a tiny fake lock with two packages:
    - one resource block each, in name order, with url and sha256 copied exactly;
    - the dev-only package is absent;
    - the `class` line is right;
    - the `test do` block is present.
  - `test_formula_from_real_lock`: every runtime package from `uv pip compile`-equivalent resolution of `python/uv.lock` (the `pluginspector` package's non-optional dependencies, transitively) appears, and none of pytest/ruff/mypy does.
  - `test_formula_ruby_syntax`, skipped unless `ruby` is on PATH: `ruby -c` on the output prints "Syntax OK".
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** with `tomllib` over `uv.lock`; walk `package.dependencies` from the root package.
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Add the release job `homebrew`.**
  - Settings: needs `pypi`; `environment: homebrew`.
  - Read the sdist URL and sha256 from `https://pypi.org/pypi/pluginspector/<v>/json`, generate the formula and attach it to the release.
  - If secret `HOMEBREW_TAP_TOKEN` is set, commit it to `pluginspector/homebrew-tap` as `Formula/pluginspector.rb`; otherwise emit `::notice::HOMEBREW_TAP_TOKEN not set; formula attached to the release only`.
  - `packaging/homebrew/README.md` explains the tap (`brew install pluginspector/tap/pluginspector`).
- [ ] **Step 6: Update the docs**, then run the checkpoint. Expected: green.
- [ ] **Step 7: Commit** "Homebrew: formula generated from the lockfile, pushed to the tap on release".

### Task 9: Release supply chain: signatures, SBOMs, reproducible builds, marketplaces

**Files:**
- Create: `scripts/repro_check.sh`, `python/tests/test_release_workflow.py`
- Modify: `.github/workflows/release.yml`, `.github/workflows/ci.yml` (job `reproducible`), `Makefile` (`repro`), `RELEASING.md`

**Interfaces:**
- Consumes: the `image` (Task 7), `homebrew` (Task 8) and `benchmarks` (Task 6) jobs.
- Produces these release jobs:
  - `sign-python`: attest-build-provenance over the sdist, the wheel and the SBOM; uploads `.sigstore.json` bundles next to them.
  - `npm-sbom`: `npm sbom --sbom-format cyclonedx --workspace <pkg>` for npm-cli, action and vscode; attached.
  - `vsix`: `npx @vscode/vsce package` in `ts/packages/vscode`, then attest and attach.
  - `vscode-marketplace`: `vsce publish --packagePath`; environment `vscode`; needs `VSCE_PAT`.
  - `open-vsx`: `npx ovsx publish`; environment `open-vsx`; needs `OVSX_PAT`.
  - `action-repo`: syncs `ts/packages/action/{action.yml,dist,README.md,LICENSE}` to the root of `pluginspector/action` and tags `v<version>` and the moving `v<major>`; environment `action`; needs `ACTION_REPO_TOKEN`.
  - Every optional publish job starts with a step that exits 0 with `::notice::<SECRET> not set; skipping` when its secret is empty.
- `repro_check.sh`: builds the sdist and wheel twice into two temp dirs with `SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)`, then builds `npm pack` of npm-cli twice, and compares sha256. Exits 1 on any difference and prints which file.

- [ ] **Step 1: Write the tests** (`test_release_workflow.py`, YAML-parsed):
  - `test_every_action_pinned_by_sha`: across all workflows, every `uses:` that is not local matches `@[0-9a-f]{40}` (or 64) and has a trailing `# v` comment in the raw text.
  - `test_publish_jobs_have_environments`: the jobs `pypi`, `npm`, `image`, `homebrew`, `vscode-marketplace`, `open-vsx` and `action-repo` each have an `environment`.
  - `test_optional_publish_jobs_skip_without_secret`: for `homebrew`, `vscode-marketplace`, `open-vsx` and `action-repo`, the first step's `run` checks its secret env and contains `exit 0` and `::notice::`.
  - `test_every_release_asset_is_attested`: the subjects of the attest steps cover the binaries, the sdist and wheel, the SBOMs, the vsix and the image.
  - `test_release_only_on_tags`: `on` is only `push.tags`.
  - `test_workflow_permissions_minimal`: top-level permissions are `contents: read`; write scopes appear only on jobs.
- [ ] **Step 2: Run.** Expected: FAIL (new jobs missing).
- [ ] **Step 3: Implement the workflow jobs**, `repro_check.sh` and `make repro`. The ci.yml job `reproducible` runs `make repro` on ubuntu (not required).
- [ ] **Step 4: Run** the tests and `make repro` locally. Expected: PASS and "reproducible: 3 artifacts identical". If the wheel differs, fix it test-first (hatch `reproducible = true`, sorted file lists) and ledger the fix.
- [ ] **Step 5: Update `RELEASING.md`:**
  - the new channels' one-time setup: GHCR package visibility public, the tap repo and token, the VS Code publisher `pluginspector` and PAT, the Open VSX namespace and token, the `pluginspector/action` repo and its Marketplace listing;
  - the new artifacts in "Check the results".
  - Then run the checkpoint. Expected: green.
- [ ] **Step 6: Commit** "Release: sign every artifact, SBOMs for npm, reproducible-build check, VS Code, Open VSX and Action marketplace jobs".

### Task 10: v1.0 checklist, security response dry run, version 1.0.0

**Files:**
- Create: `docs/release-checklist.md`, `docs/security-response.md`, `docs/security/2026-12-dry-run.md`
- Modify:
  - `SECURITY.md` (supported versions table; link to the response process);
  - the version, 0.4.0 → 1.0.0, in every place `test_versions.py` checks:
    - `python/src/pluginspector/__init__.py`, the 4 `package.json` files, `package-lock.json`, the Action's `main.ts` and rebuilt `dist/`;
    - the plugin manifests, the pinned docs, the root shim `pyproject.toml`, `.pre-commit-hooks.yaml`, the GitLab template and the example workflow;
  - `CHANGELOG.md` (1.0.0 section), `ts/packages/vscode/CHANGELOG.md`, `docs/README.md` (links), `mkdocs.yml` nav;
  - `docs/superpowers/plans/2026-12-22-pluginspector-roadmap.md` (Plan 6 row: written), `docs/parity.md` (all rows done; the "planned" markers removed).

**Interfaces:**
- Consumes: every earlier task.

Content (fixed):
- `docs/release-checklist.md` covers v1.0 and every release after, in order:
  - preconditions: main green, benchmarks regenerated, `make repro` green, docs site builds;
  - the one-time channel setup (link to RELEASING.md);
  - tag;
  - approve each environment;
  - verify each of the 7 channels with one command each:
    - PyPI: `uvx pluginspector@1.0.0 --version`;
    - npm: `npx pluginspector@1.0.0 --version`;
    - GHCR: `docker run --rm ghcr.io/pluginspector/pluginspector:1.0.0 --version` and `cosign verify`;
    - Homebrew: `brew install pluginspector/tap/pluginspector`;
    - GitHub Marketplace: the listing URL;
    - VS Code Marketplace: `code --install-extension pluginspector.pluginspector`;
    - Open VSX: the listing URL;
  - `gh attestation verify` for one artifact of each kind;
  - the docs site is deployed;
  - announce.
- The stability promise is stated here and in `docs/reports.md`:
  - 1.x keeps the `pluginspector-report/1` schema, the SARIF output, the CLI options and exit codes, and the Python API (`scan`, `inventory`, `ScanOptions`, `Report`) backward compatible;
  - rule ids never change.
- `docs/security-response.md`, steps with owners and clocks:
  1. receive (private vulnerability reporting);
  2. acknowledge ≤ 7 days;
  3. triage and severity (CVSS 4.0);
  4. fix on a private fork from a draft GHSA;
  5. CVE through the GHSA;
  6. coordinated release (patch for the latest minor);
  7. publish the advisory and credit the reporter;
  8. a post-mortem note in the changelog.
  - Plus the 90-day disclosure clock from SECURITY.md, and what counts as a security bug (SECURITY.md scope).
- `docs/security/2026-12-dry-run.md`, a tabletop run of the process against a planted issue:
  - The issue: a crafted tar symlink that escapes the extraction root if the `_target` check were removed.
  - Reproduce it on a throwaway local branch (never pushed), with a failing test.
  - Then walk each step, recording what the maintainer would click, which template text they would use, the timings, and the gaps found.
  - Fix any gap in `security-response.md`. No advisory is created on GitHub: that is visible to the org and is the maintainer's call.

- [ ] **Step 1: Write the tests.**
  - Extend `test_versions.py`: nothing new; it goes RED on the bump.
  - Add `test_release_checklist_covers_channels`: `docs/release-checklist.md` mentions each of `uvx pluginspector@`, `npx pluginspector@`, `ghcr.io/pluginspector/pluginspector`, `cosign verify`, `brew install pluginspector/tap/pluginspector`, `code --install-extension`, `open-vsx.org`, `github.com/marketplace/actions` and `gh attestation verify`.
  - Add `test_parity_has_no_planned_rows`: `docs/parity.md` does not contain "planned".
- [ ] **Step 2: Bump `__version__` to 1.0.0 and run** `uv run pytest tests/test_versions.py tests/test_docs.py -q`. Expected: FAIL (every pin, the changelog, the checklist).
- [ ] **Step 3: Write the docs**, bump every pin, run `cd ts && npm install && npm run build` (so `dist/` and the lockfile follow), and regenerate the docs and goldens if any embed the version.
- [ ] **Step 4: Run the dry run** on a local branch `security-dry-run` (deleted after; never pushed). Write the record, and fix any gap in `security-response.md`.
- [ ] **Step 5: Run** both suites (`both.sh`), `make corpus-test`, `make precision`, `make perf`, `make site`, `make repro` and `make benchmark`. Expected: all green. The static precision report must be identical to main's; regenerate `docs/benchmarks.md` for 1.0.0.
- [ ] **Step 6: Commit** "PluginSpector 1.0.0".

## Closing checks

- Every §5.3 row marked phase 6 (HTML and AI-BOM, the Docker image) is done in `docs/parity.md`, and no row says planned.
- `make site` builds with `--strict` and zero warnings; the HTML report of `plugin/` opens with no console errors and makes no network requests.
- The PR's CI is green: the required checks, plus self-scan, docs and reproducible.
- `pluginspector scan plugin --format aibom` validates as CycloneDX 1.6.
