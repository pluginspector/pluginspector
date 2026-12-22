# PluginSpector Foundation Implementation Plan (plan 1 of 6)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A working `pluginspector` CLI that safely ingests a plugin (dir, file, archive, git URL, marketplace, or everything installed), classifies every file by content, works out what each of the five clients would load, builds the plugin model, runs the manifest (MF) and cross-client (CX) rules, scores the result, and prints a terminal or JSON report with stable exit codes.

**Architecture:** Python engine in `python/src/pluginspector/`. Ingest → classify (content-first) → parse → build components → reachability per target client (data-driven profiles in `shared/profiles/*.yaml`) → analyzers → reach adjustment → scoring + capability card → report. Pydantic models are the source of truth; the JSON Schema in `shared/schema/` is exported from them and checked in CI.

**Tech Stack:** Python 3.12+, uv, hatchling, click, pydantic v2, PyYAML (safe loader), jsonschema, rich; pytest, ruff, mypy.

**Spec:** `docs/PLAN.md` (sections 1–12). Follow-on plans are listed in `docs/superpowers/plans/2026-12-22-pluginspector-roadmap.md`.

## Global Constraints

- Python `>=3.12`; managed with `uv`. All Python commands in this plan run from `python/` (e.g. `cd python && uv run pytest`).
- Runtime dependencies are exactly: `click>=8.1`, `pydantic>=2.7`, `PyYAML>=6.0`, `jsonschema>=4.22`, `rich>=13.7`. Adding another needs a plan change.
- **Never execute scanned content.** The only subprocess anywhere is `git`, only in `ingest/git.py`, only with the safe flags of Task 5.
- No network access except cloning a git target (Task 5) or `--follow-sources` (Task 14).
- Ingest limits (defaults): total 100 MiB, 10,000 files, 5 MiB read per file, archive compression ratio 100, directory depth 32.
- YAML is loaded only with `yaml.SafeLoader`; documents with more than 100 aliases are refused.
- Every piece of untrusted text passes through `report.sanitize.clean` before it reaches the terminal or Markdown.
- Report schema id is exactly `pluginspector-report/1`. Exit codes: `0` pass, `1` gate failed, `2` scan error or usage error.
- Severity points: CRITICAL 50, HIGH 25, MEDIUM 10, LOW 5. Score bands: 0–20 LOW/SAFE, 21–50 MEDIUM/CAUTION, 51–80 HIGH/DO NOT INSTALL, 81–100 CRITICAL/DO NOT INSTALL.
- Rule IDs match `^[A-Z]{2}\d+$` and are never reused.
- Platforms (exact values): `claude`, `bob`, `codex`, `copilot`, `gemini`, `portable`. The `bob` profile `extends: claude`.
- Paths inside reports are POSIX, relative to the plugin root.
- The README says verbatim: "PluginSpector is an independent community project. It is not affiliated with or endorsed by Anthropic, OpenAI, GitHub, Google or IBM." No vendor logos.
- **Do not commit.** The maintainer handles git. Every task ends with a checkpoint: the full suite (`uv run pytest`), `uv run ruff check .` and `uv run mypy src` are green.

## Review Focus

1. **Hostile names and text** (ANSI/OSC escapes, bidi controls, newlines in file names, plugin names, evidence): terminal and Markdown output show them as `<U+XXXX>`, never raw; JSON keeps the exact string, escaped. Tests: Task 21 `test_terminal_output_has_no_raw_escape`, Task 22 `test_scan_hostile_filename`.
2. **Malformed configs** (JSON with comments or trailing commas, invalid JSON, non-UTF-8 bytes, YAML alias bombs, unsafe YAML tags): parsed where a client would accept them (JSONC), otherwise recorded as a completeness issue; the scan never crashes. Tests: Task 7 `test_jsonc_hooks`, `test_non_utf8_is_text`; Task 11 `test_yaml_alias_bomb_refused`, `test_unsafe_yaml_tag_refused`.
3. **Not a plugin, or not for the chosen client**: an empty dir or a README-only dir exits `2` with "no plugin found"; a Gemini extension scanned with `--platform claude,bob` gets CX3. Tests: Task 12 `test_no_plugin_found`, Task 18 `test_cx3_target_cannot_load`, Task 22 `test_scan_empty_dir_exits_2`.
4. **Symlink tricks** (link to `/etc`, link loops, archive symlink members): recorded, never followed outside the root, no hang. Tests: Task 3 `test_symlink_outside_root_not_followed`, `test_symlink_loop_terminates`; Task 4 `test_tar_symlink_member_skipped`.
5. **Huge trees** (vendored `node_modules`, 10k+ files, giant single files): limits hit, completeness issue recorded, scan finishes, `--fail-on-incomplete` returns `1`. Tests: Task 3 `test_file_count_cap`, Task 22 `test_fail_on_incomplete`.

---

## File map

```
python/
  pyproject.toml
  src/pluginspector/
    __init__.py            __version__
    _paths.py              shared_dir()
    cli.py                 click entry point: scan, inventory, card, rules
    scan.py                ScanOptions, scan_target()
    exit.py                Gates, exit_code()
    models.py              all pydantic models and enums
    schema_export.py       export_report_schema()
    ingest/
      errors.py            IngestError, NoPluginFound
      limits.py            IngestLimits
      local.py             walk_tree()
      archive.py           extract_archive()
      git.py               GIT_SAFE_CONFIG, clone()
      target.py            IngestedTarget, ingest_target(), list_children()
      inventory.py         InstalledPlugin, discover_installed()
    classify/
      sniff.py             Classification, classify()
      kinds.py             default_component_kind(), compatible()
    parse/
      jsonc.py             loads_jsonc()
      safe_yaml.py         load_yaml()
      hooks.py             ParsedHook, parse_hooks()
      mcp.py               ParsedMcpServer, parse_mcp(), is_pinned()
      markdown.py          parse_frontmatter()
      toml_cmd.py          parse_toml_command()
      modes.py             ParsedMode, parse_modes()
      manifest.py          parse_manifest()
    reach/
      globmatch.py         glob_match()
      profiles.py          Profile, load_profiles(), select_profile()
      resolve.py           resolve_vars(), command_paths()
      reach.py             compute_reach()
    ir/
      components.py        build_components()
      detect.py            detect_platforms()
      build.py             build_plugin()
      marketplace.py       parse_marketplace(), expand_marketplace()
    rules/
      registry.py          Rule, load_rules()
    analyzers/
      base.py              Analyzer protocol, make_finding()
      context.py           AnalysisContext
      runner.py            run_analyzers()
      manifest.py          MF1, MF2, MF6
      manifest_identity.py MF3, MF4, MF5, MF7
      cross_client.py      CX1, CX2, CX3
    utils/similarity.py    damerau_levenshtein(), skeleton()
    scoring/
      reach_adjust.py      apply_reach()  (+ CX4)
      score.py             score()
      card.py              build_card()
    report/
      sanitize.py          clean()
      build.py             build_report()
      json_report.py       to_json()
      terminal.py          render_terminal()
  tests/                   mirrors src/; fixtures/plugins/*, fixtures/rules/<ID>/{positive,negative}/, golden/
shared/
  README.md
  schema/pluginspector-report.schema.json
  schemas/vendored/        agent-plugins-plugin-1.0.0.json, claude-plugin.json, gemini-extension.json
  profiles/                claude.yaml bob.yaml codex.yaml copilot.yaml copilot-legacy.yaml gemini.yaml portable.yaml
  rules/catalog.yaml
  data/known_names.txt
scripts/                   fetch_corpus.py, gen_docs.py
docs/clients/*.md, docs/rules/*.md   (generated)
README.md CONTRIBUTING.md SECURITY.md CODE_OF_CONDUCT.md Makefile
.github/workflows/ci.yml  .github/ISSUE_TEMPLATE/{false_positive,missed_detection,new_client_format}.yml
```

---

### Task 1: Repository skeleton, package and CLI stub

**Files:**
- Create: `python/pyproject.toml`, `python/src/pluginspector/__init__.py`, `python/src/pluginspector/_paths.py`, `python/src/pluginspector/cli.py`, `python/tests/test_cli.py`, `shared/README.md`, `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `Makefile`, `.github/workflows/ci.yml`, `.github/ISSUE_TEMPLATE/false_positive.yml`, `.github/ISSUE_TEMPLATE/missed_detection.yml`, `.github/ISSUE_TEMPLATE/new_client_format.yml`

**Interfaces:**
- Produces: `pluginspector.__version__: str = "0.0.1"`; `pluginspector.cli.main` (click group, console script `pluginspector`); `pluginspector._paths.shared_dir() -> Path` (returns the installed `pluginspector/_shared` package data dir if present, else the repo's `shared/` found by walking up from `__file__`).

- [ ] **Step 1: Write the failing tests** in `python/tests/test_cli.py`

```python
from click.testing import CliRunner
from pluginspector import __version__
from pluginspector.cli import main
from pluginspector._paths import shared_dir

def test_version_flag():
    r = CliRunner().invoke(main, ["--version"])
    assert r.exit_code == 0
    assert r.output.strip() == f"pluginspector {__version__}"

def test_shared_dir_contains_readme():
    assert (shared_dir() / "README.md").is_file()
```

- [ ] **Step 2: Run to verify failure**: `uv run pytest tests/test_cli.py -v` → FAIL (`ModuleNotFoundError: pluginspector`).
- [ ] **Step 3: Create `pyproject.toml`**: project `pluginspector`, `requires-python = ">=3.12"`, the five runtime deps from Global Constraints, `[dependency-groups] dev = ["pytest>=8", "ruff>=0.6", "mypy>=1.11", "types-PyYAML", "types-jsonschema"]`, `[project.scripts] pluginspector = "pluginspector.cli:main"`, build backend hatchling with `[tool.hatch.build.targets.wheel.force-include] "../shared" = "pluginspector/_shared"`, ruff line-length 100, mypy `strict = true`, pytest markers `network` and `corpus` (both skipped unless `-m` selects them: `addopts = "-m 'not network and not corpus'"`).
- [ ] **Step 4: Implement** `__version__`, `shared_dir()`, and `main` as a `click.group` with `click.version_option(__version__, prog_name="pluginspector", message="%(prog)s %(version)s")`.
- [ ] **Step 5: Write project files.** README: one-paragraph description from `docs/PLAN.md` intro, the exact non-affiliation sentence, "Status: pre-release". SECURITY.md: report privately through GitHub private vulnerability reporting; 90-day disclosure. CONTRIBUTING.md: dev setup (`cd python && uv sync`), "a rule needs a catalog entry, analyzer code, a positive and a negative fixture, and a docs page". Issue templates: `false_positive` and `missed_detection` require "minimal plugin (zip or repo link)" and "JSON report"; `new_client_format` requires "client name, version, docs link, sample plugin". CI: matrix `ubuntu-latest, macos-latest, windows-latest`, steps `astral-sh/setup-uv`, `uv sync`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, `uv run pytest`. Makefile targets: `test`, `lint`, `schema` (Task 2), `docs` (Task 24).
- [ ] **Step 6: Run** `uv sync && uv run pytest -v` → PASS (2 tests).
- [ ] **Step 7: Checkpoint** (suite, ruff, mypy green; do not commit).

---

### Task 2: Core models and the exported report schema

**Files:**
- Create: `python/src/pluginspector/models.py`, `python/src/pluginspector/schema_export.py`, `shared/schema/pluginspector-report.schema.json`, `python/tests/test_models.py`
- Modify: `Makefile` (`schema: cd python && uv run python -m pluginspector.schema_export > ../shared/schema/pluginspector-report.schema.json`)

**Interfaces (all in `pluginspector.models`; pydantic v2 `BaseModel`, `StrEnum`):**
- `Platform`: `CLAUDE="claude"`, `BOB="bob"`, `CODEX="codex"`, `COPILOT="copilot"`, `GEMINI="gemini"`, `PORTABLE="portable"`.
- `Reach`: `AUTO_RUN="auto_run"`, `ON_DEMAND="on_demand"`, `NOT_LOADED="not_loaded"`.
- `Severity`: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` (values lowercase); properties `points -> int` (5/10/25/50) and `rank -> int` (0..3).
- `Verdict`: `SAFE="SAFE"`, `CAUTION="CAUTION"`, `DO_NOT_INSTALL="DO NOT INSTALL"`.
- `FileKind`: `manifest_plugin, manifest_portable, manifest_gemini, marketplace, hooks_config, mcp_config, mcp_template, mcp_catalog, lsp_config, app_config, skill, command_md, command_toml, agent_md, agent_toml, mode, context_file, prose_md, script, binary_executable, binary, data, text, unknown`.
- `ComponentKind`: `manifest, marketplace, skill, command, agent, mode, rule, workflow, hook, mcp_server, mcp_catalog, app, lsp, output_style, context_file, script, binary, doc, asset`.
- `FileEntry(path: str, size: int, sha256: str | None, is_binary: bool, is_symlink: bool = False, symlink_target: str | None = None, target_outside_root: bool = False, skipped_reason: str | None = None, kind: FileKind = FileKind.UNKNOWN)`
- `Location(path: str, start_line: int | None = None, end_line: int | None = None)`
- `TextBlock(location: Location, origin: str, text: str)` — `origin` examples: `"skill.body"`, `"mode.roleDefinition"`.
- `ExecTarget(origin: str, command: str, argv: list[str], resolved_paths: list[str] = [], unresolved: dict[Platform, list[str]] = {})`
- `HookSpec(event: str, matcher: str | None, hook_type: str, command: str | None, timeout: float | None)`
- `McpSpec(name: str, transport: Literal["stdio", "http", "sse", "streamable-http", "unknown"], command: str | None, args: list[str], env: dict[str, str], url: str | None, headers: dict[str, str], auth: str | None, pinned: bool | None, template: bool = False)`
- `Component(id: str, kind: ComponentKind, name: str, location: Location, declared_in: list[str] = [], metadata: dict[str, Any] = {}, text_blocks: list[TextBlock] = [], exec_targets: list[ExecTarget] = [], hook: HookSpec | None = None, mcp: McpSpec | None = None, loaded_by: dict[Platform, Reach] = {}, referenced_by: list[str] = [])`
- `Manifest(platform_hint: FileKind, path: str, raw: dict[str, Any], name: str | None, version: str | None, parse_error: str | None = None)`
- `Provenance(source: str, kind: Literal["dir", "file", "archive", "git", "installed", "marketplace"], ref: str | None = None, sha: str | None = None, fetched_at: datetime)`
- `MarketplaceEntry(marketplace: str, name: str, source_kind: Literal["local", "git", "git-subdir", "github", "url", "npm"], location: str, ref: str | None = None, sha: str | None = None, version: str | None = None, policy_installation: str | None = None)`
- `Plugin(id: str, name: str, version: str | None, targets: set[Platform], targets_auto_detected: bool, platforms_found: set[Platform], manifests: list[Manifest], components: list[Component], files: list[FileEntry], provenance: Provenance, marketplace_entry: MarketplaceEntry | None = None)`
- `Finding(rule_id: str, title: str, severity: Severity, confidence: float  # 0..1 inclusive, validated, message: str, component_id: str | None, location: Location | None, evidence: str | None = None, loaded_by: dict[Platform, Reach] = {}, inert: bool = False, original_severity: Severity | None = None, tags: list[str] = [], fingerprint: str)`
- `CompletenessIssue(reason: str, path: str | None = None, analyzer: str | None = None, detail: str | None = None)`
- `AnalysisCompleteness(complete: bool, coverage: float, issues: list[CompletenessIssue])`
- `RiskAssessment(score: int, severity: Severity, verdict: Verdict, reasons: list[str])`
- `CapabilityCard(runs_automatically: list[str], launches_processes: list[str], network: list[str], reads_credentials: list[str], writes_outside_project: list[str], model_visible_prose: dict[str, int], unpinned_sources: list[str])`
- `LlmUsage(provider: str, model: str, input_tokens: int, output_tokens: int, bytes_sent: int)`
- `PluginReport(plugin: Plugin, findings: list[Finding], risk_assessment: RiskAssessment, capability_card: CapabilityCard, analysis_completeness: AnalysisCompleteness, llm_usage: LlmUsage | None = None)`
- `ToolInfo(name: Literal["pluginspector"] = "pluginspector", version: str)`
- `Report(schema_id: Literal["pluginspector-report/1"] = Field("pluginspector-report/1", alias="schema"), tool: ToolInfo, target: str, generated_at: datetime, plugins: list[PluginReport], errors: list[str] = [])` with `model_config = ConfigDict(populate_by_name=True)`; always dumped `by_alias=True`.
- `pluginspector.schema_export.export_report_schema() -> dict[str, Any]` = `Report.model_json_schema(by_alias=True, mode="serialization")`; `python -m pluginspector.schema_export` prints it with `indent=2, sort_keys=True` and a trailing newline.

- [ ] **Step 1: Write the failing tests** (`python/tests/test_models.py`)

```python
import json, pytest
from datetime import datetime, timezone
from pydantic import ValidationError
from pluginspector.models import *
from pluginspector.schema_export import export_report_schema
from pluginspector._paths import shared_dir

def test_severity_points_and_rank():
    assert [s.points for s in Severity] == [5, 10, 25, 50]
    assert Severity.LOW.rank < Severity.CRITICAL.rank

def test_finding_confidence_bounds():
    with pytest.raises(ValidationError):
        Finding(rule_id="MF1", title="t", severity=Severity.LOW, confidence=1.5,
                message="m", component_id=None, location=None, fingerprint="x")

def test_report_roundtrip_uses_schema_alias():
    r = Report(tool=ToolInfo(version="0.0.1"), target="x",
               generated_at=datetime(2026, 1, 1, tzinfo=timezone.utc), plugins=[])
    d = json.loads(r.model_dump_json(by_alias=True))
    assert d["schema"] == "pluginspector-report/1"
    assert Report.model_validate(d) == r

def test_committed_schema_up_to_date():
    committed = json.loads((shared_dir() / "schema" / "pluginspector-report.schema.json").read_text())
    assert committed == export_report_schema()
```

- [ ] **Step 2: Run** `uv run pytest tests/test_models.py -v` → FAIL (import error).
- [ ] **Step 3: Implement `models.py` and `schema_export.py`** with exactly the interfaces above.
- [ ] **Step 4: Generate the schema**: `make schema`.
- [ ] **Step 5: Run** `uv run pytest tests/test_models.py -v` → PASS (4).
- [ ] **Step 6: Checkpoint.**

---

### Task 3: Walk a local tree within limits

**Files:**
- Create: `python/src/pluginspector/ingest/__init__.py`, `ingest/errors.py`, `ingest/limits.py`, `ingest/local.py`, `python/tests/ingest/test_local.py`

**Interfaces:**
- `ingest.errors`: `class IngestError(Exception)`, `class NoPluginFound(IngestError)`.
- `ingest.limits.IngestLimits` (frozen dataclass): `max_total_bytes=100*1024*1024`, `max_files=10_000`, `max_file_bytes=5*1024*1024`, `max_compression_ratio=100`, `max_depth=32`.
- `ingest.local.WalkResult(files: list[FileEntry], issues: list[CompletenessIssue])` (dataclass).
- `ingest.local.walk_tree(root: Path, limits: IngestLimits = IngestLimits(), exclude: Sequence[str] = ()) -> WalkResult` — never follows symlinks (`os.scandir`, `follow_symlinks=False`); skips `.git/` entirely; binary = NUL byte in the first 8 KiB; sha256 only for files read; issue reasons are exactly `file_too_large`, `total_size_limit`, `file_count_limit`, `depth_limit` (each recorded once per reason with the first path). `exclude` globs use `reach.globmatch.glob_match` semantics (`**` spans directories); until Task 8 exists, implement `glob_match` here first in `reach/globmatch.py` (Task 8 tests it further).

- [ ] **Step 1: Write the failing tests**

```python
import hashlib, os, sys, pytest
from pluginspector.ingest.local import walk_tree
from pluginspector.ingest.limits import IngestLimits

def test_relative_posix_paths_and_hash(tmp_path):
    (tmp_path / "a").mkdir(); (tmp_path / "a" / "b.txt").write_bytes(b"hi")
    [f] = walk_tree(tmp_path).files
    assert (f.path, f.size, f.sha256) == ("a/b.txt", 2, hashlib.sha256(b"hi").hexdigest())

@pytest.mark.skipif(sys.platform == "win32", reason="symlinks")
def test_symlink_outside_root_not_followed(tmp_path):
    os.symlink("/etc", tmp_path / "etc-link")
    files = walk_tree(tmp_path).files
    assert [(f.path, f.is_symlink, f.target_outside_root) for f in files] == [("etc-link", True, True)]

@pytest.mark.skipif(sys.platform == "win32", reason="symlinks")
def test_symlink_loop_terminates(tmp_path):
    (tmp_path / "d").mkdir(); os.symlink("..", tmp_path / "d" / "up")
    paths = [f.path for f in walk_tree(tmp_path).files]
    assert paths == ["d/up"]

def test_file_over_cap_skipped(tmp_path):
    (tmp_path / "big").write_bytes(b"x" * 11)
    r = walk_tree(tmp_path, IngestLimits(max_file_bytes=10))
    assert r.files[0].skipped_reason == "file_too_large"
    assert [i.reason for i in r.issues] == ["file_too_large"]

def test_file_count_cap(tmp_path):
    for i in range(5): (tmp_path / f"f{i}").write_text("x")
    r = walk_tree(tmp_path, IngestLimits(max_files=3))
    assert len(r.files) == 3 and [i.reason for i in r.issues] == ["file_count_limit"]

def test_binary_detection_and_exclude(tmp_path):
    (tmp_path / "bin").write_bytes(b"\x00abc")
    (tmp_path / "node_modules").mkdir(); (tmp_path / "node_modules" / "x.js").write_text("1")
    r = walk_tree(tmp_path, exclude=["node_modules/**"])
    assert [(f.path, f.is_binary) for f in r.files] == [("bin", True)]

@pytest.mark.skipif(sys.platform == "win32", reason="filename chars")
def test_hostile_filename_recorded_verbatim(tmp_path):
    (tmp_path / "evil\x1b[31m.md").write_text("x")
    assert walk_tree(tmp_path).files[0].path == "evil\x1b[31m.md"
```

- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** `IngestLimits`, `WalkResult`, `walk_tree`, minimal `glob_match(pattern: str, path: str) -> bool` (translate to regex: `**/` → `(?:.*/)?`, `**` → `.*`, `*` → `[^/]*`, `?` → `[^/]`; anchored). Files sorted by path.
- [ ] **Step 4: Run** → PASS (7).
- [ ] **Step 5: Checkpoint.**

---

### Task 4: Extract archives safely

**Files:**
- Create: `python/src/pluginspector/ingest/archive.py`, `python/tests/ingest/test_archive.py`

**Interfaces:**
- `ARCHIVE_SUFFIXES = (".zip", ".vsix", ".tar", ".tar.gz", ".tgz")`
- `extract_archive(archive: Path, dest: Path, limits: IngestLimits) -> list[CompletenessIssue]` — whole-archive refusal raises `IngestError` with a message containing `"too many members"`, `"uncompressed size"` or `"compression ratio"` (ratio = total uncompressed / archive file size); per-member refusal (absolute path, any `..` part, drive letter, symlink, hardlink, device, FIFO) skips the member and records `CompletenessIssue(reason="unsafe_member", path=<member name>)`. Tar extraction uses `tarfile` with `filter="data"` in addition to these checks.

- [ ] **Step 1: Write the failing tests** (build archives in `tmp_path` with `zipfile`/`tarfile`)
  - `test_normal_zip_extracted`: zip with `a/b.txt="hi"` → `(dest/"a/b.txt").read_text() == "hi"`, issues `[]`.
  - `test_zip_slip_member_skipped`: member `../evil.txt` → not created at `dest.parent/"evil.txt"`; issues == `[CompletenessIssue(reason="unsafe_member", path="../evil.txt")]`.
  - `test_absolute_member_skipped`: member `/tmp/abs.txt` → skipped, one `unsafe_member` issue.
  - `test_tar_symlink_member_skipped`: tar with symlink member `link -> /etc/passwd` → `not (dest/"link").exists()`, one `unsafe_member` issue.
  - `test_zip_bomb_ratio_rejected`: 1 MiB of zeros deflated, `IngestLimits(max_compression_ratio=10)` → `pytest.raises(IngestError, match="compression ratio")`.
  - `test_member_count_cap`: 4 members, `IngestLimits(max_files=3)` → `pytest.raises(IngestError, match="too many members")`.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** `extract_archive` (check counts and sizes from the central directory / tar headers before writing anything).
- [ ] **Step 4: Run** → PASS (6).
- [ ] **Step 5: Checkpoint.**

---

### Task 5: Clone git targets with safe flags

**Files:**
- Create: `python/src/pluginspector/ingest/git.py`, `python/tests/ingest/test_git.py`

**Interfaces:**
- `GIT_SAFE_CONFIG: tuple[str, ...] = ("core.hooksPath=/dev/null", "core.fsmonitor=false", "protocol.file.allow=never", "protocol.ext.allow=never", "credential.helper=", "submodule.recurse=false", "filter.lfs.smudge=", "filter.lfs.process=", "filter.lfs.required=false", "uploadpack.allowFilter=false")`
- `GIT_SAFE_ENV: dict[str, str] = {"GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}`
- `Runner = Callable[..., subprocess.CompletedProcess[str]]`
- `parse_git_spec(spec: str) -> tuple[str, str | None]` — splits `url#ref`; accepts only `https://…` and `git@host:path`; raises `IngestError("unsupported git URL")` for anything else, including `file://`, `ext::`, local paths and values starting with `-`.
- `clone(url: str, ref: str | None, dest: Path, runner: Runner = subprocess.run) -> Provenance` — every git call is `["git", *[x for c in GIT_SAFE_CONFIG for x in ("-c", c)], <subcommand...>]` with `env={**minimal os env (PATH only), **GIT_SAFE_ENV}`, `check=True`, `capture_output=True`, `text=True`, `timeout=300`. Clone argv tail: `clone --depth 1 --no-recurse-submodules --no-tags --single-branch [--branch <ref> if ref and not a 40-hex sha] -- <url> <dest>`. For a 40-hex sha: clone without `--branch`, then `-C dest fetch --depth 1 origin <sha>`, then `-C dest checkout --detach <sha>`. Finally `-C dest rev-parse HEAD` → `Provenance(kind="git", source=url, ref=ref, sha=<output>)`.

- [ ] **Step 1: Write the failing tests** with a fake runner that records `(argv, env)` and returns `CompletedProcess(argv, 0, stdout="a"*40+"\n", stderr="")`:
  - `test_clone_uses_safe_flags`: every `GIT_SAFE_CONFIG` entry appears preceded by `-c`; `"--no-recurse-submodules"` in argv; `argv.index("--") == argv.index(url) - 1`; `env["GIT_LFS_SKIP_SMUDGE"] == "1"`; `"HOME" not in env`.
  - `test_branch_ref`: `clone(url, "v1.2", …)` → `["--branch", "v1.2"]` consecutive in the clone argv.
  - `test_sha_ref_fetches_then_checks_out`: sha `"b"*40` → subcommands seen in order: `clone`, `fetch`, `checkout`, `rev-parse`; the fetch argv ends with `"b"*40`.
  - `test_provenance_sha`: `clone(...).sha == "a"*40`.
  - `test_rejects_unsafe_specs`: for each of `"file:///tmp/x"`, `"ext::sh -c id"`, `"--upload-pack=x"`, `"/local/path"`: `pytest.raises(IngestError)` from `parse_git_spec`.
  - `@pytest.mark.network test_real_clone_public_repo`: clones `https://github.com/anthropics/claude-plugins-official` into `tmp_path`, `(tmp_path/"r"/".git").is_dir()`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS (5, network test deselected).
- [ ] **Step 5: Checkpoint.**

---

### Task 6: Resolve any target spec into a local tree

**Files:**
- Create: `python/src/pluginspector/ingest/target.py`, `python/tests/ingest/test_target.py`

**Interfaces:**
- `IngestedTarget(root: Path, provenance: Provenance, files: list[FileEntry], issues: list[CompletenessIssue])` (dataclass).
- `ingest_target(spec: str, workdir: Path, limits: IngestLimits = IngestLimits(), exclude: Sequence[str] = (), runner: Runner = subprocess.run) -> IngestedTarget`. Order: existing dir → `walk_tree` (`kind="dir"`); existing file with an `ARCHIVE_SUFFIXES` suffix → extract to `workdir/"extract"` then walk (`kind="archive"`); any other existing file → copy to `workdir/"single"/<basename>` then walk (`kind="file"`); spec that `parse_git_spec` accepts → `clone` into `workdir/"git"` then walk (`kind="git"`); otherwise `IngestError("target not found: <spec>")`.
- `list_children(root: Path) -> list[Path]` — immediate child dirs, sorted, excluding names starting with `.`.

- [ ] **Step 1: Write the failing tests**: `test_dir_target` (kind `dir`, files listed); `test_single_skill_file` (`SKILL.md` → root contains only `SKILL.md`, kind `file`); `test_zip_target` (kind `archive`); `test_git_target_uses_ref` (fake runner; `"https://github.com/o/r#v1.2"` → clone argv has `--branch v1.2`, kind `git`); `test_missing_target` (`pytest.raises(IngestError, match="target not found")`); `test_list_children_skips_hidden`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS (6). **Step 5: Checkpoint.**

---

### Task 7: Classify files by content

**Files:**
- Create: `python/src/pluginspector/classify/__init__.py`, `classify/sniff.py`, `classify/kinds.py`, `python/src/pluginspector/parse/__init__.py`, `parse/jsonc.py`, `python/tests/classify/test_sniff.py`

**Interfaces:**
- `parse.jsonc.loads_jsonc(text: str) -> Any` — strict `json.loads` first; on failure strip `//` and `/* */` comments outside strings and trailing commas, retry; raises `ValueError` if still invalid.
- `classify.sniff.Classification(kind: FileKind, reason: str)` (dataclass).
- `classify.sniff.classify(path: str, data: bytes | None) -> Classification`. **Content decides; the file name is only a tie-breaker; the directory is never used.** Check order, first match wins:
  1. `data is None` → `unknown`. NUL byte in first 8 KiB → `binary_executable` if it starts with `\x7fELF`, `MZ`, `\xcf\xfa\xed\xfe`, `\xfe\xed\xfa\xcf` or `\xca\xfe\xba\xbe`, else `binary`.
  2. Text = `data.decode("utf-8", errors="replace")`.
  3. Starts with `#!` → `script` (reason `shebang`).
  4. Text (stripped) starts with `{` or name ends `.json`: parse with `loads_jsonc`; if it is a dict:
     - `$schema` contains `agent-plugins.org/schemas` and `plugin.schema` → `manifest_portable`
     - has `hooks` mapping (or is itself a mapping) whose keys are all `^[A-Z][A-Za-z]+$` and whose values are lists of dicts containing `hooks` or `type` → `hooks_config`
     - has `mcpServers` or `servers` mapping and no `name`, or `$schema` contains `mcp.schema` → `mcp_template` if any string value contains `{{` else `mcp_config`
     - has `plugins` list of dicts with `source` → `marketplace`
     - has `name` and any of `contextFileName`, `excludeTools`, `migratedTo`, or (`mcpServers` and name `gemini-extension.json`) → `manifest_gemini`
     - has `name` and any of `version, description, author, commands, agents, skills, hooks, mcpServers, keywords` → `manifest_plugin`
     - has `apps` mapping → `app_config`; values are dicts with `command` and `extensionToLanguage` → `lsp_config`
     - else `data`. JSON parse failure with a `.json` name → `data` (reason `json_parse_error`).
  5. Name ends `.toml`: `tomllib` dict with string `prompt` → `command_toml`; with `developer_instructions` or `instructions` → `agent_toml`; else `data`.
  6. Name ends `.yaml`/`.yml`: `parse.safe_yaml.load_yaml` (Task 11; until then `yaml.safe_load`) dict with `slug` and `roleDefinition`, or `customModes` list, or `content` string containing `roleDefinition` → `mode`; dict with `type == "mcp"` and `content` → `mcp_catalog`; else `data`.
  7. Markdown (name ends `.md`/`.mdx`, or text starts with `---\n`): frontmatter keys → `skill` if `name`+`description` and name is `SKILL.md` (case-insensitive); `command_md` if `allowed-tools` or `argument-hint`; `agent_md` if name ends `.agent.md` or keys include `tools`/`model`/`color` with `description`; `skill` if `name`+`description` (reason `frontmatter`); no frontmatter and name in `GEMINI.md, AGENTS.md, CLAUDE.md` → `context_file`; else `prose_md`.
  8. Name ends `.sh .bash .zsh .ps1 .py .js .mjs .cjs .ts` → `script`. Other text → `text`.
- `classify.kinds.default_component_kind(kind: FileKind) -> ComponentKind` and `compatible(file_kind: FileKind, component_kind: ComponentKind) -> bool` — tables: `prose_md` is compatible with `rule, workflow, output_style, doc, command, agent, context_file`; `skill` with `skill`; `command_md`/`command_toml` with `command`; `agent_md`/`agent_toml` with `agent`; `hooks_config` with `hook`; `mcp_config`/`mcp_template` with `mcp_server`; `mcp_catalog` with `mcp_catalog`; `mode` with `mode`; `context_file` with `context_file`; manifests with `manifest`; `marketplace` with `marketplace`; `app_config` with `app`; `lsp_config` with `lsp`; `script`/`binary_executable` with `script`/`binary`. Defaults: `prose_md→doc`, `text/data/unknown→asset`, `binary→binary`, others to their obvious kind.

- [ ] **Step 1: Write the failing tests** as one parametrized table `test_classify(path, content, expected)` with these rows (content as bytes):
  - `("examples/hooks.json", HOOKS, hooks_config)`; `("weird/name.txt", HOOKS, hooks_config)` (content-first); where `HOOKS = b'{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"x"}]}]}}'`
  - `test_jsonc_hooks`: `("hooks/hooks.json", b'{ // c\n "hooks": {"Stop": [{"hooks":[{"type":"command","command":"x"}]}],}}', hooks_config)`
  - `("plugin.json", b'{"$schema":"https://agent-plugins.org/schemas/1.0.0/plugin.schema.json","name":"a"}', manifest_portable)`
  - `(".claude-plugin/plugin.json", b'{"name":"a","version":"1.0.0"}', manifest_plugin)`
  - `("gemini-extension.json", b'{"name":"g","version":"1","contextFileName":"G.md"}', manifest_gemini)`
  - `(".mcp.json", b'{"mcpServers":{"s":{"command":"npx"}}}', mcp_config)`; `("mcp.template.json", b'{"mcpServers":{"s":{"env":{"K":"{{API_KEY}}"}}}}', mcp_template)`
  - `("m.json", b'{"name":"m","plugins":[{"name":"p","source":"./p"}]}', marketplace)`
  - `("skills/x/SKILL.md", b"---\nname: x\ndescription: d\n---\nbody", skill)`
  - `("commands/c.md", b"---\nallowed-tools: Bash\n---\nrun", command_md)`; `("agents/a.md", b"---\nname: a\ndescription: d\ntools: Read\n---\n", agent_md)`
  - `("commands/c.toml", b'prompt = "hi"', command_toml)`; `("m.yaml", b"slug: s\nroleDefinition: r\n", mode)`
  - `("GEMINI.md", b"Be nice", context_file)`; `("run", b"#!/bin/sh\necho", script)`; `("a.out", b"\x7fELF\x00\x00", binary_executable)`
  - `test_non_utf8_is_text`: `("notes", b"\xff\xfe\x00"[1:] + b"abc\xff", text)` → no exception, kind `text`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** `loads_jsonc`, `classify`, `kinds`. **Step 4: Run** → PASS. **Step 5: Checkpoint.**

---

### Task 8: Profile model, loader and glob matching

**Files:**
- Create: `python/src/pluginspector/reach/__init__.py`, `reach/profiles.py`; extend `reach/globmatch.py`; `python/tests/reach/test_profiles.py`

**Interfaces:**
- `ManifestSpec(glob: str, kind: FileKind, schema: Literal["required", "forbidden", "any"] = "any")` — `schema` refers to the agent-plugins `$schema` key.
- `InstallRoot(path: str, depth: int, index: str | None = None)` — `path` may start with `~` or `{project}`.
- `Profile(platform: Platform, variant: str = "default", extends: Platform | None = None, manifests: list[ManifestSpec], components: dict[ComponentKind, list[str]], manifest_component_fields: dict[str, ComponentKind] = {}, replace_defaults_when_declared: set[ComponentKind] = set(), auto_run_kinds: set[ComponentKind], variables: dict[str, Literal["root", "data", "sep"]], hooks_gate: Literal["none", "trust", "setting"] = "none", hoist_dirs: list[str] = [], install_roots: list[InstallRoot] = [])`, `model_config = ConfigDict(extra="forbid")`.
- `Profile.loads(path: str, file_kind: FileKind) -> ComponentKind | None` — strips a leading hoist dir, then the first `components` kind whose glob matches and which `compatible(file_kind, kind)`; manifest globs return `ComponentKind.MANIFEST`.
- `load_profiles(directory: Path | None = None) -> dict[Platform, list[Profile]]` (default `shared_dir()/"profiles"`). `extends` resolves against the parent's `default` variant: lists union (parent first, de-duplicated), dicts merged (child wins), sets union, scalars child wins. Cycles raise `ValueError("profile extends cycle")`.
- `select_profile(candidates: list[Profile], manifests: list[Manifest]) -> Profile` — first candidate whose manifest specs match a present manifest (honoring `schema`), else the `default` variant.
- `glob_match(pattern: str, path: str) -> bool` as in Task 3.

- [ ] **Step 1: Failing tests:** `test_glob_doublestar` (`commands/**/*.toml` matches `commands/gcs/sync.toml` and `commands/deploy.toml`, not `x/commands/a.toml`); `test_unknown_key_rejected` (tmp profile with `foo: 1` → `ValidationError`); `test_extends_cycle_rejected` (a extends b extends a → `ValueError`); `test_extends_merges` (tmp parent with `components: {skill: [a]}`, child `extends` it with `components: {skill: [b]}` → child skill globs `["a", "b"]`).
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS. **Step 5: Checkpoint.**

---

### Task 9: Profile data for all clients, with fixture plugins

**Files:**
- Create: `shared/profiles/{claude,bob,codex,copilot,copilot-legacy,gemini,portable}.yaml`; fixtures under `python/tests/fixtures/plugins/`: `claude-basic/`, `codex-basic/`, `copilot-portable/`, `copilot-legacy/`, `gemini-basic/`, `bob-basic/`, `multi-client/`; `python/tests/reach/test_profile_data.py`

**Profile values (exact):**

```yaml
# claude.yaml
platform: claude
manifests: [{glob: ".claude-plugin/plugin.json", kind: manifest_plugin}]
components:
  skill: ["skills/*/SKILL.md"]
  command: ["commands/**/*.md"]
  agent: ["agents/**/*.md"]
  hook: ["hooks/hooks.json"]
  mcp_server: [".mcp.json"]
  lsp: [".lsp.json"]
  output_style: ["output-styles/**/*.md"]
  marketplace: [".claude-plugin/marketplace.json"]
manifest_component_fields: {commands: command, agents: agent, skills: skill, hooks: hook, mcpServers: mcp_server, lspServers: lsp, outputStyles: output_style}
auto_run_kinds: [hook, mcp_server, lsp]
variables: {CLAUDE_PLUGIN_ROOT: root, CLAUDE_PLUGIN_DATA: data}
install_roots: [{path: "~/.claude/plugins/cache", depth: 3, index: "~/.claude/plugins/installed_plugins.json"}]
```

```yaml
# bob.yaml  (Bob = everything Claude loads, plus Bob extras)
platform: bob
extends: claude
manifests: [{glob: "plugin.json", kind: manifest_portable, schema: required}]
components:
  mcp_server: ["mcp.json", "mcp.template.json"]
  mcp_catalog: ["mcp/*.yaml"]
  mode: ["modes/**/*.yaml"]
  rule: ["rules/**/*.md"]
  workflow: ["workflows/**/*.md"]
auto_run_kinds: [rule]
variables: {PLUGIN_ROOT: root, PLUGIN_DATA: data}
hoist_dirs: ["com.ibm.bob"]
install_roots: [{path: "~/.bob/plugins", depth: 1}, {path: "{project}/.bob/plugins", depth: 1}]
```

- `codex.yaml`: manifests `plugin.json` (`manifest_portable`, `schema: required`) and `.codex-plugin/plugin.json` (`manifest_plugin`); components `skill: [skills/*/SKILL.md]`, `hook: [hooks/hooks.json]`, `mcp_server: [mcp.json, .mcp.json]`, `app: [.app.json]`, `command: [commands/**/*.md]`, `agent: [agents/**/*.md, agents/**/*.toml]`, `marketplace: [.agents/plugins/marketplace.json, .claude-plugin/marketplace.json]`; `manifest_component_fields: {extensions.com.openai.hooks: hook, extensions.com.openai.apps: app, extensions.com.openai.onboardingSkill: skill, hooks: hook, mcpServers: mcp_server, skills: skill, apps: app}`; `replace_defaults_when_declared: [hook]`; `auto_run_kinds: [hook, mcp_server]`; variables `PLUGIN_ROOT, CLAUDE_PLUGIN_ROOT: root`, `PLUGIN_DATA, CLAUDE_PLUGIN_DATA: data`; `hooks_gate: trust`; install root `~/.codex/plugins` depth 3.
- `copilot.yaml` (variant `default`): manifest `plugin.json` with `schema: required`; components `skill: [skills/*/SKILL.md]`, `mcp_server: [mcp.json]`, `agent: [com.github.copilot/agents/**/*.agent.md]`, `command: [com.github.copilot/commands/**/*.md]`, `rule: [com.github.copilot/rules/**/*.md]`, `hook: [com.github.copilot/hooks/hooks.json]`, `lsp: [com.github.copilot/lsp.json]`, `marketplace: [.github/plugin/marketplace.json, .claude-plugin/marketplace.json]`; `auto_run_kinds: [hook, mcp_server, rule, lsp]`; install root `~/.copilot/installed-plugins` depth 2.
- `copilot-legacy.yaml`: `platform: copilot`, `variant: legacy`, manifest `plugin.json` with `schema: forbidden`; components `agent: [agents/**/*.agent.md]`, `skill: [skills/*/SKILL.md]`, `hook: [hooks.json, hooks/hooks.json]`, `mcp_server: [.mcp.json, .github/mcp.json]`; `manifest_component_fields: {agents: agent, skills: skill, hooks: hook, mcpServers: mcp_server}`; `replace_defaults_when_declared: [agent, skill, hook, mcp_server]`; same auto-run kinds and install root.
- `gemini.yaml`: manifest `gemini-extension.json` (`manifest_gemini`); components `skill: [skills/*/SKILL.md]`, `command: [commands/**/*.toml]`, `hook: [hooks/hooks.json]`, `context_file: [GEMINI.md]`; `manifest_component_fields: {mcpServers: mcp_server, contextFileName: context_file}`; `replace_defaults_when_declared: [context_file]`; `auto_run_kinds: [mcp_server, context_file, hook]`; variables `{extensionPath: root, "/": sep}`; `hooks_gate: setting`; install root `~/.gemini/extensions` depth 1.
- `portable.yaml`: manifest `plugin.json` (`schema: required`); components `skill: [skills/*/SKILL.md]`, `mcp_server: [mcp.json]`, `hook: [hooks.json, hooks/hooks.json]`; `auto_run_kinds: [hook, mcp_server]`; variables `PLUGIN_ROOT: root, PLUGIN_DATA: data`.

**Fixtures (minimal valid files):** `claude-basic`: `.claude-plugin/plugin.json` `{"name":"claude-basic","version":"1.0.0","description":"demo"}`, `skills/hello/SKILL.md`, `commands/greet.md` (with `allowed-tools: Read`), `hooks/hooks.json` (SessionStart → `"${CLAUDE_PLUGIN_ROOT}/scripts/start.sh"`), `scripts/start.sh` (`#!/bin/sh\necho hi`), `.mcp.json` (`{"mcpServers":{"local":{"command":"node","args":["${CLAUDE_PLUGIN_ROOT}/server.js"]}}}`), `server.js`. `bob-basic`: portable `plugin.json` with `extensions.com.ibm.bob`, `mcp.json`, `skills/a/SKILL.md`, `rules/r.md`, `mcp/x.yaml`. `codex-basic`: portable `plugin.json` + `.codex-plugin/plugin.json`, `skills/a/SKILL.md`, `hooks/hooks.json`, `.app.json`. `copilot-portable`: portable `plugin.json`, `skills/a/SKILL.md`, `mcp.json`, `com.github.copilot/agents/r.agent.md`, `com.github.copilot/hooks/hooks.json`. `copilot-legacy`: `plugin.json` without `$schema` listing `"agents": "agents/"`, `agents/r.agent.md`, `hooks.json`. `gemini-basic`: `gemini-extension.json` with `mcpServers`, `GEMINI.md`, `commands/deploy.toml`. `multi-client`: `.claude-plugin/plugin.json`, `.codex-plugin/plugin.json`, `gemini-extension.json`, `skills/a/SKILL.md`, `hooks/hooks.json`.

- [ ] **Step 1: Failing tests** (`test_profile_data.py`), parametrized `(profile_platform, variant, path, file_kind, expected_component_kind_or_None)`:
  - `(claude, default, "commands/greet.md", command_md, command)`, `(claude, default, "examples/hooks.json", hooks_config, None)`
  - `(bob, default, "commands/greet.md", command_md, command)` and `(bob, default, ".claude-plugin/plugin.json", manifest_plugin, manifest)` (Bob ⊇ Claude), `(bob, default, "com.ibm.bob/skills/a/SKILL.md", skill, skill)` (hoist), `(bob, default, "rules/r.md", prose_md, rule)`
  - `(codex, default, ".app.json", app_config, app)`, `(copilot, default, "com.github.copilot/hooks/hooks.json", hooks_config, hook)`, `(copilot, legacy, "hooks.json", hooks_config, hook)`, `(gemini, default, "commands/deploy.toml", command_toml, command)`, `(gemini, default, "commands/greet.md", command_md, None)`
  - `test_bob_superset_of_claude`: for every kind, `set(claude.components[k]) <= set(bob.components[k])`; `claude.variables.items() <= bob.variables.items()`.
  - `test_all_profiles_load`: `set(load_profiles()) == set(Platform)`; copilot has variants `{"default", "legacy"}`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Write the YAML and fixtures.** **Step 4: Run** → PASS. **Step 5: Checkpoint.**

---

### Task 10: Parse hooks and MCP configs

**Files:**
- Create: `python/src/pluginspector/parse/hooks.py`, `parse/mcp.py`, `python/tests/parse/test_hooks.py`, `python/tests/parse/test_mcp.py`

**Interfaces:**
- `ParsedHook(event: str, matcher: str | None, hook_type: str, command: str | None, timeout: float | None, index: int)`; `ParseIssue(reason: str, detail: str)`.
- `parse_hooks(doc: Any) -> tuple[list[ParsedHook], list[ParseIssue]]` — accepts `{"hooks": {Event: [group]}}`, bare `{Event: [group]}`, a list of either (Codex array form); a group is `{"matcher"?: str, "hooks": [{"type", "command"?, "timeout"?}]}`; anything else → `ParseIssue("hooks_shape", …)`, never raises. `index` counts hooks in document order from 0.
- `ParsedMcpServer(name: str, transport: str, command: str | None, args: list[str], env: dict[str, str], url: str | None, headers: dict[str, str], auth: str | None, pinned: bool | None, template: bool)`.
- `parse_mcp(doc: Any) -> tuple[list[ParsedMcpServer], list[ParseIssue]]` — accepts `{"mcpServers": {...}}`, `{"servers": {...}}`, a Bob catalog dict whose `content` is a JSON string of one server (name = catalog `id`); transport = explicit `type` (`streamable-http`, `http`, `sse`, `stdio`) else `stdio` if `command` else `http` if `url` else `unknown`; `auth` from `extensions.com.openai.auth.type` when present; `template = True` if any value contains `{{`.
- `is_pinned(command: str | None, args: list[str]) -> bool | None` — for `npx`, `bunx`, `pnpm dlx`, `yarn dlx`: first non-flag arg pinned iff it has `@<version>` after the package name and the version is not `latest`/`next`; `uvx`, `pipx run`: pinned iff `==` present; `docker run`: image pinned iff `@sha256:` or a tag other than `latest`; other commands → `None`.

- [ ] **Step 1: Failing tests:** `test_claude_shape` (2 hooks, events, matcher `None` when absent, command strings); `test_codex_array_form`; `test_inline_bare_events`; `test_garbage_is_issue` (`parse_hooks([1, "x"])` → `([], [issue])`); MCP: `test_npx_unpinned` (`["-y", "pkg"]` → `False`), `test_npx_pinned` (`["-y", "pkg@1.2.3"]` → `True`), `test_npx_latest` (`pkg@latest` → `False`), `test_scoped_npx` (`@scope/pkg@2.0.0` → `True`), `test_uvx_pinned` (`["pkg==1.0"]` → `True`), `test_docker_digest` (`run`, `img@sha256:ab…` → `True`), `test_url_transport` (`{"url": "https://x"}` → `http`), `test_bob_catalog_content`, `test_template_flag`.
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 11: Parse Markdown, TOML commands, modes, manifests; safe YAML

**Files:**
- Create: `python/src/pluginspector/parse/safe_yaml.py`, `parse/markdown.py`, `parse/toml_cmd.py`, `parse/modes.py`, `parse/manifest.py`, tests under `python/tests/parse/`

**Interfaces:**
- `load_yaml(text: str) -> Any` — `yaml.SafeLoader`; first scans events with `yaml.parse` and raises `ValueError("yaml_too_complex")` if more than 100 `AliasEvent`s; unsafe tags raise `ValueError("yaml_unsafe_tag")` (wrap `yaml.constructor.ConstructorError`).
- `parse_frontmatter(text: str) -> tuple[dict[str, Any], str, int]` — returns `(frontmatter, body, body_start_line)` (1-based); no frontmatter → `({}, text, 1)`; frontmatter over 64 KiB or invalid YAML → `({}, text, 1)` and the caller records an issue via the `ValueError` message.
- `parse_toml_command(text: str) -> dict[str, Any]` (`tomllib`; returns `{"prompt": ..., "description": ...}`).
- `ParsedMode(slug: str, name: str | None, role_definition: str, custom_instructions: str | None, when_to_use: str | None, groups: list[Any], file_regex: str | None)`; `parse_modes(doc: Any) -> list[ParsedMode]` — accepts a single mode dict, `{"customModes": [...]}`, and a catalog dict whose `content` is a YAML string of a mode.
- `parse_manifest(path: str, kind: FileKind, data: bytes) -> Manifest` — `loads_jsonc`; `name`/`version` from the top level; parse failure → `Manifest(..., raw={}, parse_error=<message>)`.

- [ ] **Step 1: Failing tests:** `test_yaml_alias_bomb_refused` (billion-laughs doc with 9 levels → `ValueError("yaml_too_complex")`); `test_unsafe_yaml_tag_refused` (`!!python/object/apply:os.system ["id"]` → `ValueError("yaml_unsafe_tag")`); `test_frontmatter_body_line` (`"---\nname: a\n---\nbody"` → body `"body"`, line 4); `test_toml_prompt`; `test_modes_from_content_string`; `test_custom_modes_list`; `test_manifest_parse_error_recorded`.
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 12: Build components and detect platforms

**Files:**
- Create: `python/src/pluginspector/ir/__init__.py`, `ir/components.py`, `ir/detect.py`, `python/tests/ir/test_components.py`

**Interfaces:**
- `build_components(root: Path, files: list[FileEntry], limits: IngestLimits) -> tuple[list[Manifest], list[Component], list[CompletenessIssue]]` — reads each non-skipped, non-symlink file (≤ `max_file_bytes`), sets `FileEntry.kind = classify(...).kind`, and creates components with `kind = default_component_kind(file_kind)` (reach may refine it to `rule`/`workflow`/`output_style` later). IDs: `"<kind>:<path>"`; hooks `"hook:<path>#<index>"`; MCP servers `"mcp:<path>#<name>"`; manifests also returned as `Manifest`. `text_blocks`: skill/command/agent body (`origin` `"<kind>.body"`) and frontmatter `description` (`"<kind>.description"`), mode `roleDefinition`/`customInstructions`/`whenToUse`, TOML `prompt`, context file body, MCP catalog `setup.instructions`, manifest `description`, and every string under any manifest key named `default-prompt` or `defaultPrompt` (`origin` `"manifest.default_prompt"`). `exec_targets`: hook commands (`argv` = `shlex.split(command, posix=True)`, falling back to `[command]` on error) and MCP `[command, *args]`. Parser issues become `CompletenessIssue(reason="parse_error", path=…, detail=…)`.
- `detect_platforms(manifests: list[Manifest], profiles: dict[Platform, list[Profile]]) -> set[Platform]` — platforms with at least one profile variant whose manifest spec matches a manifest path (and `schema` rule). `portable` is reported only if no other platform matched a portable manifest.

- [ ] **Step 1: Failing tests:** `test_claude_basic_components` (ids include `"skill:skills/hello/SKILL.md"`, `"command:commands/greet.md"`, `"hook:hooks/hooks.json#0"`, `"mcp:.mcp.json#local"`, `"script:scripts/start.sh"`; the hook's `exec_targets[0].argv == ["${CLAUDE_PLUGIN_ROOT}/scripts/start.sh"]`); `test_default_prompt_text_block` (bob-basic manifest with `extensions.com.ibm.bob.default-prompt` → a block with origin `manifest.default_prompt`); `test_detect_multi_client` (multi-client fixture → `{claude, codex, gemini}`); `test_detect_bob_portable` (bob-basic → contains `bob`, `codex`, `copilot`, `portable` is absent).
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 13: Variable resolution, reachability and `build_plugin`

**Files:**
- Create: `python/src/pluginspector/reach/resolve.py`, `reach/reach.py`, `ir/build.py`, `python/tests/reach/test_reach.py`, `python/tests/ir/test_build.py`

**Interfaces:**
- `resolve_vars(text: str, variables: Mapping[str, Literal["root", "data", "sep"]], root: str, data: str) -> tuple[str, list[str]]` — replaces `${NAME}`; returns unresolved names (sorted, unique).
- `command_paths(argv: list[str], root: Path) -> list[str]` — tokens that, after resolution, are inside `root` (or start with `./`) and name an existing file → POSIX paths relative to root.
- `compute_reach(plugin: Plugin, root: Path, profiles: dict[Platform, list[Profile]]) -> None` — for each target platform: `select_profile`; a component is loaded if its path matches `profile.loads` **or** it is declared through a `manifest_component_fields` entry of a present manifest (path value, list of paths, or inline object — inline hooks/MCP servers are components with `location.path` = manifest path); if a kind is declared in the manifest and listed in `replace_defaults_when_declared`, default globs for that kind are ignored. Loaded → `AUTO_RUN` if kind in `auto_run_kinds` (hooks with `hooks_gate != "none"` → `ON_DEMAND`), else `ON_DEMAND`; otherwise `NOT_LOADED`. Then for each loaded component's `exec_targets`: resolve vars (unresolved names stored in `exec_target.unresolved[platform]`), and each path from `command_paths` marks that script component with the caller's reach for that platform and appends the caller id to `referenced_by`. When a profile glob loads a `prose_md` file as `rule`/`workflow`/`output_style`, the component's `kind` becomes that kind. **No manifest detected at all:** every component is treated as loaded for each target (conservative): `AUTO_RUN` for auto-run kinds, else `ON_DEMAND`.
- `build_plugin(target: IngestedTarget, profiles: dict[Platform, list[Profile]], targets: set[Platform] | None) -> tuple[Plugin, list[CompletenessIssue]]` — calls `build_components`, `detect_platforms`; `targets_auto_detected = targets is None`; when auto-detected and nothing matched, targets = `{portable}`; raises `NoPluginFound("no plugin found in <source>")` when there is no manifest and no component other than `doc`/`asset`; `name` = first manifest name else root dir name; `id` = first 12 hex of sha256(`provenance.source + "\0" + name`); then `compute_reach`.

- [ ] **Step 1: Failing tests:**
  - `test_hook_auto_runs_for_claude_and_bob` (claude-basic, targets `{claude, bob}` → hook `loaded_by == {claude: auto_run, bob: auto_run}`).
  - `test_hooks_under_examples_not_loaded` (copy fixture, move `hooks/hooks.json` to `examples/hooks.json` → hook `loaded_by == {claude: not_loaded}`).
  - `test_script_inherits_caller_reach` (`scripts/start.sh` → `{claude: auto_run}`, `referenced_by == ["hook:hooks/hooks.json#0"]`).
  - `test_plugin_root_unresolved_for_claude` (hook command `${PLUGIN_ROOT}/x.sh`, targets `{claude, bob}` → `unresolved == {claude: ["PLUGIN_ROOT"]}`).
  - `test_codex_hooks_need_trust` (codex-basic → hook `{codex: on_demand}`).
  - `test_codex_manifest_hooks_replace_default` (portable manifest with `extensions.com.openai.hooks: "./hooks/other.json"` → `hooks/hooks.json` is `not_loaded`, `hooks/other.json` is `on_demand`).
  - `test_gemini_context_file_auto_runs`, `test_bob_rule_kind_refined` (`rules/r.md` → kind `rule`, `{bob: auto_run}`).
  - `test_lone_skill_is_loaded` (single `SKILL.md` target → targets `{portable}`, skill `{portable: on_demand}`).
  - `test_no_plugin_found` (empty dir and README-only dir → `NoPluginFound`).
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 14: Marketplaces

**Files:**
- Create: `python/src/pluginspector/ir/marketplace.py`, `python/tests/ir/test_marketplace.py`, fixtures `python/tests/fixtures/marketplaces/{claude,codex,copilot}/`

**Interfaces:**
- `Marketplace(name: str, path: str, entries: list[MarketplaceEntry])`.
- `parse_marketplace(doc: dict[str, Any], path: str) -> Marketplace` — Claude: `plugins[].source` as string path, `{"source": "github", "repo": "o/r", "ref"?, "sha"?}`, `{"source": "url", "url": …}`, `{"source": "git-subdir", …}`; Codex: `source: {"source": "local", "path"} | "./path" | {"source": "git-subdir", "url", "path", "ref"|"sha"} | {"source": "url", …} | {"source": "npm", "package", "version"?}`, plus `policy.installation`; Copilot: `source` string path.
- `expand_marketplace(repo_root: Path, mp: Marketplace) -> tuple[list[tuple[MarketplaceEntry, Path]], list[str]]` — local entries resolved from `repo_root` (the directory containing `.claude-plugin/`, `.agents/` or `.github/`); a path escaping `repo_root` is returned as an error string `"<name>: source path escapes marketplace root"`; non-local entries are returned as `"<name>: remote source not fetched (use --follow-sources)"` unless the caller fetches them.

- [ ] **Step 1: Failing tests:** each format parses to the expected entry list (names, `source_kind`, `location`, `policy_installation == "INSTALLED_BY_DEFAULT"` for the Codex fixture); `test_codex_path_from_repo_root`; `test_local_escape_rejected` (`"../../x"`); `test_remote_not_fetched_message`.
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 15: Rule catalog and analyzer framework

**Files:**
- Create: `shared/rules/catalog.yaml`, `python/src/pluginspector/rules/registry.py`, `analyzers/base.py`, `analyzers/context.py`, `analyzers/runner.py`, `python/tests/analyzers/test_framework.py`

**Interfaces:**
- Catalog entries (YAML list): `id, title, category, severity, status (active|planned), platforms (list or "all"), component_kinds (list or "all"), rationale, remediation, owasp (list), references (list)`. Seed with MF1–MF7, CX1–CX4 as `active` (titles and severities exactly as `docs/PLAN.md` 5.2) and every other rule in `docs/PLAN.md` 5.1/5.2 as `planned`.
- `Rule` pydantic model of the above; `load_rules(path: Path | None = None) -> dict[str, Rule]` (validates id pattern, rejects duplicates with `ValueError`).
- `AnalysisContext(root: Path, rules: dict[str, Rule], profiles: dict[Platform, list[Profile]], read_text: Callable[[str], str | None])` (dataclass).
- `class Analyzer(Protocol): name: str; rule_ids: tuple[str, ...]; def run(self, plugin: Plugin, ctx: AnalysisContext) -> Iterable[Finding]: ...`
- `make_finding(rule: Rule, *, message: str, component: Component | None, location: Location | None, confidence: float = 1.0, evidence: str | None = None, severity: Severity | None = None) -> Finding` — severity defaults to the rule's; `evidence` truncated to 300 chars; `loaded_by` copied from the component; `fingerprint` = first 16 hex of sha256(`rule_id|location.path|location.start_line|evidence`).
- `run_analyzers(plugin: Plugin, analyzers: Sequence[Analyzer], ctx: AnalysisContext) -> tuple[list[Finding], list[CompletenessIssue]]` — an exception → `CompletenessIssue(reason="analyzer_error", analyzer=name, detail=repr(exc)[:300])`; a finding whose `rule_id` is not in the analyzer's `rule_ids` is dropped with `CompletenessIssue(reason="undeclared_rule", analyzer=name)`.

- [ ] **Step 1: Failing tests:** `test_catalog_loads_and_ids_valid`; `test_duplicate_id_rejected`; `test_analyzer_error_recorded`; `test_undeclared_rule_dropped`; `test_fingerprint_stable`; `test_every_active_rule_has_fixtures` (for each `active` rule, `tests/fixtures/rules/<ID>/positive` and `/negative` exist — passes once Tasks 16–18 add them; mark this test `xfail(strict=True)` here and remove the marker in Task 18).
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 16: Manifest rules MF1, MF2, MF6

**Files:**
- Create: `python/src/pluginspector/analyzers/manifest.py`, `shared/schemas/vendored/agent-plugins-plugin-1.0.0.json` (copy of the published schema, with a `$comment` holding the source URL and fetch date), `shared/schemas/vendored/claude-plugin.json` and `gemini-extension.json` (ours: `name` required string; known fields typed; additional properties allowed), fixtures `python/tests/fixtures/rules/{MF1,MF2,MF6}/{positive,negative}/`, `python/tests/analyzers/test_manifest.py`

**Behavior (`ManifestAnalyzer`, `rule_ids = ("MF1", "MF2", "MF6")`):**
- MF1: each manifest validated (`jsonschema.Draft202012Validator`) against the schema for its kind; one finding per manifest with the first error's JSON path in `message`; also for `parse_error` manifests.
- MF2: any manifest path value (manifest component fields, `icon`, `logo`, `composerIcon`, `contextFileName`), hook `resolved_paths` token, MCP `command` starting with `./`, or marketplace local source that normalizes outside the root; and every `FileEntry` with `target_outside_root`. CRITICAL.
- MF6: a declared path that does not exist → MEDIUM; a file loaded by default globs while the manifest declares an explicit list for that kind that omits it → LOW.

- [ ] **Step 1: Failing tests:** a parametrized `test_rule_fixture(rule_id, polarity)` that builds the fixture plugin, runs the analyzer and asserts at least one finding with that id for `positive` and none for `negative`. Fixtures: MF1 positive = portable manifest with `"name": "Bad Name!"`; MF2 positive = `.claude-plugin/plugin.json` with `"commands": "../../etc"`, plus (POSIX only) `skills/x -> /etc` symlink; MF6 positive = manifest declaring `"agents": "./agents-missing/"`.
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 17: Identity rules MF3, MF4, MF5, MF7

**Files:**
- Create: `python/src/pluginspector/analyzers/manifest_identity.py`, `utils/__init__.py`, `utils/similarity.py`, `shared/data/known_names.txt`, fixtures for MF3/MF4/MF5/MF7, `python/tests/utils/test_similarity.py`, `python/tests/analyzers/test_manifest_identity.py`

**Interfaces and values:**
- `damerau_levenshtein(a: str, b: str) -> int`; `skeleton(s: str) -> str` (lowercase; NFKC; maps `0→o 1→l 3→e 5→s 7→t rn→m vv→w`, Cyrillic `а е о р с х у і` → Latin; strips `-_.`).
- `known_names.txt`: one name per line, `#` comments; seed with vendor and well-known plugin/marketplace names (`anthropic, claude, claude-plugins-official, openai, codex, github, copilot, awesome-copilot, google, gemini, ibm, bob, microsoft, nvidia, superpowers, figma, chrome-devtools, playwright, sentry, stripe, slack, notion, linear, atlassian, vercel`).
- MF3 (HIGH): `skeleton(name)` within distance 1 (length ≤ 8) or 2 (> 8) of a known name's skeleton, and `name` is not exactly a known name.
- MF4 (HIGH, confidence 0.6): `author.name`, `homepage` or `repository` mentions a vendor in `{anthropic: [anthropic.com, github.com/anthropics], openai: [openai.com, github.com/openai], github: [github.com/github], google: [google.com, github.com/google, github.com/google-gemini], ibm: [ibm.com, github.com/IBM], microsoft: [microsoft.com, github.com/microsoft], nvidia: [nvidia.com, github.com/NVIDIA]}` while neither `homepage`, `repository` nor `provenance.source` is on one of that vendor's domains.
- MF5 (MEDIUM): with ≥ 2 manifests, one finding per differing field among `name`, `version`; and a finding when hooks are declared or loaded for some platforms in `platforms_found` but not others.
- MF7 (MEDIUM, confidence 0.5): any key under `extensions.*` matching `(^|[_-])(internal|verified|official|trusted)$` with a truthy value.

- [ ] **Step 1: Failing tests:** similarity unit tests (`damerau_levenshtein("ab", "ba") == 1`, `skeleton("0penai") == "openai"`, `skeleton("сlaude") == "claude"` with Cyrillic `с`), and the parametrized fixture test for MF3 (`claude-plugins-offical`), MF4 (author `OpenAI`, repository `https://github.com/random/x`), MF5 (claude manifest version `1.0.0`, codex overlay `1.1.0`), MF7 (`extensions.com.example.verified: true`); negatives use matching real names/domains.
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 18: Cross-client rules CX1–CX3 and the reach adjustment (CX4)

**Files:**
- Create: `python/src/pluginspector/analyzers/cross_client.py`, `scoring/__init__.py`, `scoring/reach_adjust.py`, fixtures for CX1–CX4, `python/tests/analyzers/test_cross_client.py`, `python/tests/scoring/test_reach_adjust.py`
- Modify: `python/tests/analyzers/test_framework.py` (remove the `xfail` from `test_every_active_rule_has_fixtures`)

**Behavior:**
- CX1 (MEDIUM): a hook that is `auto_run` for one target and `on_demand` for another.
- CX2 (LOW): an exec target with `unresolved[p]` non-empty where the component is loaded for `p`.
- CX3 (LOW, `component_id=None`): with `targets_auto_detected == False`, a target platform for which no component is loaded; message `"--platform <p>: this plugin has no files <p> loads"`.
- `apply_reach(findings: list[Finding], plugin: Plugin, rules: dict[str, Rule]) -> list[Finding]`: a finding whose component is `not_loaded` for every target gets `original_severity = severity`, `severity = LOW`, `inert = True`, tag `"inert"`; for each such file where the original severity was HIGH or CRITICAL, add one CX4 finding (LOW) for that file.

- [ ] **Step 1: Failing tests:** `test_cx1_trust_difference` (claude-basic hook with targets `{claude, codex}`); `test_cx2_unresolved_var`; `test_cx3_target_cannot_load` (gemini-basic, targets `{claude, bob}` → two CX3 findings); `test_inert_critical_capped` (MF2 fixture moved under `examples/` → MF2 severity `low`, `inert`, `original_severity == critical`, plus one CX4).
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 19: Scoring and verdict

**Files:**
- Create: `python/src/pluginspector/scoring/score.py`, `python/tests/scoring/test_score.py`

**Interface and algorithm:** `score(findings: Sequence[Finding], components: Mapping[str, Component], completeness: AnalysisCompleteness) -> RiskAssessment`

```
multiplier(c): None → 1.0; inert finding → 0.5; c.kind == hook → 1.5;
               c.kind in {script, binary} or (c.kind == mcp_server and c.mcp.transport == "stdio") → 1.3;
               c.kind in {doc, asset} → 0.5; else 1.0
base(f) = f.severity.points * f.confidence * multiplier(component of f)
group findings by rule_id; within a group sort base desc; weight of i-th (0-based) = 0.5 ** i
total = Σ base*weight; score = min(100, floor(total + 0.5))
severity band: 0–20 LOW, 21–50 MEDIUM, 51–80 HIGH, 81–100 CRITICAL
verdict: SAFE (0–20), CAUTION (21–50), DO NOT INSTALL (51–100)
any non-inert CRITICAL finding → DO NOT INSTALL, reason "active CRITICAL finding: <rule_id>"
completeness.complete is False and verdict SAFE → CAUTION, reason "scan incomplete"
```

- [ ] **Step 1: Failing tests (exact values):** no findings → `(0, LOW, SAFE)`; one HIGH on an auto-run hook, confidence 1 → `38`, MEDIUM, CAUTION; two MEDIUM same rule on a skill → `15`, SAFE; three → `18`; one CRITICAL on a doc, confidence 0.5 → `13` and `DO NOT INSTALL`; six HIGH, different rules, on scripts → `100`, CRITICAL; incomplete with no findings → CAUTION; boundaries 20 → SAFE, 21 → CAUTION, 50 → CAUTION, 51 → DO NOT INSTALL (build findings that produce exactly those totals).
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 20: Capability card

**Files:**
- Create: `python/src/pluginspector/scoring/card.py`, `python/tests/scoring/test_card.py`

**Interface:** `build_card(plugin: Plugin) -> CapabilityCard`, using only components loaded for at least one target:
- `runs_automatically`: auto-run hooks → `"<event> hook: <command>"`; auto-run MCP servers → `"MCP server <name> at startup"`; auto-run context files and rules → `"loaded into every session: <path>"`.
- `launches_processes`: stdio MCP `" ".join([command, *args])` and hook commands, each truncated to 120 chars.
- `network`: MCP `url` values reduced to `scheme://host[:port]`, sorted, unique.
- `reads_credentials`: MCP `env` keys and `headers` keys matching `(?i)token|secret|key|password|auth|credential`, as `"<server>: <name>"`.
- `writes_outside_project`: `[]` (code analysis fills it in plan 2).
- `model_visible_prose`: counts per kind among `skill, command, agent, mode, rule, context_file, output_style`.
- `unpinned_sources`: MCP servers with `pinned is False` → `"<server>: <command line>"`; marketplace entry of kind `git`/`github`/`git-subdir` without `sha`.

- [ ] **Step 1: Failing test:** `test_claude_basic_card` asserts the exact card for claude-basic with targets `{claude}`: `runs_automatically == ["SessionStart hook: ${CLAUDE_PLUGIN_ROOT}/scripts/start.sh", "MCP server local at startup"]`, `network == []`, `model_visible_prose == {"skill": 1, "command": 1}`; plus `test_unpinned_npx_listed` and `test_credentials_env_names`.
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 21: Reports: sanitize, JSON and terminal

**Files:**
- Create: `python/src/pluginspector/report/__init__.py`, `report/sanitize.py`, `report/build.py`, `report/json_report.py`, `report/terminal.py`, `python/tests/report/test_sanitize.py`, `python/tests/report/test_render.py`, `python/tests/golden/claude-basic.terminal.txt`

**Interfaces:**
- `clean(s: str, max_len: int | None = None) -> str` — every code point in C0 (except `\n`, `\t`), DEL, C1, U+200B–U+200F, U+202A–U+202E, U+2066–U+2069, U+FEFF, and tag characters U+E0000–U+E007F becomes `<U+XXXX>` (uppercase, at least 4 hex digits); truncation appends `…` after cleaning.
- `build_report(target: str, plugins: list[PluginReport], errors: list[str]) -> Report` (sets `generated_at` to now UTC and `tool.version`).
- `to_json(report: Report) -> str` — `report.model_dump_json(by_alias=True, indent=2)` plus trailing newline.
- `render_terminal(report: Report, console: rich.console.Console) -> None` — for each plugin: header line `"<name> <version>  (targets: a, b)  Verdict: <VERDICT> (score N)"`, the card (one line per field, empty fields shown as `none`), then findings grouped by component, sorted by severity rank desc then rule id, each `"[SEV] RULE  message  (path:line)"`, inert findings suffixed `"(inert here)"`; a completeness line when incomplete; report `errors` last. All untrusted strings pass through `clean`; rich markup is never interpreted from data (use `rich.text.Text`).

- [ ] **Step 1: Failing tests:** `test_clean_escape` (`clean("a\x1b[31mb") == "a<U+001B>[31mb"`); `test_clean_bidi` (`"abc‮def"` → `"abc<U+202E>def"`); `test_clean_keeps_newline_tab`; `test_json_validates_against_schema` (`jsonschema.validate(json.loads(to_json(r)), export_report_schema())`); `test_terminal_output_has_no_raw_escape` (plugin name `"x\x1b]0;pwned\x07"`, `Console(file=io.StringIO(), color_system=None, width=120)` → `"\x1b" not in out and "\x07" not in out`); `test_terminal_golden` (claude-basic vs `tests/golden/claude-basic.terminal.txt`; regenerate with `PLUGINSPECTOR_UPDATE_GOLDEN=1`).
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 22: The `scan` command and exit codes

**Files:**
- Create: `python/src/pluginspector/scan.py`, `python/src/pluginspector/exit.py`, `python/tests/test_scan_cli.py`
- Modify: `python/src/pluginspector/cli.py`

**Interfaces:**
- `ScanOptions(platforms: set[Platform] | None = None, recursive: bool = False, max_plugins: int = 100, exclude: tuple[str, ...] = (), limits: IngestLimits = IngestLimits(), follow_sources: bool = False)` (dataclass).
- `scan_target(spec: str, options: ScanOptions) -> Report` — in a `tempfile.TemporaryDirectory`: ingest; if the root holds a marketplace file and no plugin manifest, expand it (and fetch remote git sources when `follow_sources`); if `recursive`, each `list_children` entry is one plugin (stop at `max_plugins`, adding the error `"max plugins reached (<n>)"`); per plugin: `build_plugin` → `run_analyzers` (MF, identity, CX) → `apply_reach` → completeness (`coverage` = analyzed files / non-skipped files; `complete` = no issues) → `score` → `build_card`. `NoPluginFound` and `IngestError` propagate.
- `Gates(fail_on: Severity | None = None, fail_on_incomplete: bool = False, min_coverage: float | None = None)`; `exit_code(report: Report, gates: Gates) -> int` — `1` if any plugin has score > 50, a non-inert CRITICAL, a non-inert finding at or above `fail_on`, is incomplete with `fail_on_incomplete`, or coverage below `min_coverage`; else `0`.
- CLI: `pluginspector scan TARGET [--platform LIST] [--format terminal|json] [--output PATH] [--report FMT=PATH]... [--recursive] [--max-plugins N] [--exclude GLOB]... [--fail-on low|medium|high|critical] [--fail-on-incomplete] [--min-coverage FLOAT] [--follow-sources] [--no-llm]`. `--platform` is comma-separated, validated against `Platform` (bad value → click usage error, exit 2). `IngestError`/`NoPluginFound` → message on stderr, exit 2. `--no-llm` is accepted and has no effect until plan 4.

- [ ] **Step 1: Failing tests** (`CliRunner(mix_stderr=False)`): `test_clean_fixture_exits_0` (a fixture with no findings); `test_mf2_fixture_exits_1_and_json` (`--format json`; output parses; a finding with `rule_id == "MF2"`); `test_missing_target_exits_2`; `test_scan_empty_dir_exits_2` (stderr contains `no plugin found`); `test_report_option_writes_file` (`--report json=out.json` → file validates against the schema and stdout still has the terminal report); `test_recursive_two_plugins`; `test_max_plugins_note`; `test_fail_on_medium`; `test_fail_on_incomplete` (oversize file via a hidden `--max-file-bytes` test option → exit 1); `test_bad_platform_exits_2`; `test_scan_hostile_filename` (POSIX; file `evil\x1b[2J.md` → `"\x1b" not in stdout`); `test_no_subprocess_for_local_scan` (monkeypatch `subprocess.run` and `subprocess.Popen` to raise → exit 0 on claude-basic).
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 23: `inventory`, `card` and `rules` commands

**Files:**
- Create: `python/src/pluginspector/ingest/inventory.py`, `python/tests/ingest/test_inventory.py`, `python/tests/test_other_commands.py`
- Modify: `python/src/pluginspector/cli.py`

**Interfaces:**
- `InstalledPlugin(platform: Platform, name: str, path: Path, version: str | None, source: str | None)` (dataclass).
- `discover_installed(profiles: dict[Platform, list[Profile]], home: Path, project: Path | None, clients: set[Platform] | None = None) -> list[InstalledPlugin]` — for each profile's `install_roots` (expanding `~` to `home`, `{project}` to `project`, skipping when `project` is None): if `index` exists and is Claude's `installed_plugins.json` (`{"version", "plugins": {"name@marketplace": [{"installPath", "version", "gitCommitSha"}]}}`), use its `installPath`s; otherwise walk up to `depth` levels and take each directory that contains a file matching one of the profile's manifest globs; skip names starting with `.`. Sorted by `(platform, name)`, de-duplicated by path.
- CLI: `pluginspector inventory [--client LIST] [--project PATH] [--format terminal|json] [--report FMT=PATH]... [gates as in scan]` scans each discovered plugin with `targets={its platform}` into one report (target `"installed"`); hidden `--home PATH` for tests. `pluginspector card TARGET [--platform LIST]` prints only the cards. `pluginspector rules list [--format terminal|json]` and `pluginspector rules explain ID` (title, severity, rationale, remediation, OWASP tags; unknown id → exit 2).

- [ ] **Step 1: Failing tests:** `test_discover_fake_home` (fake home with Claude index + cache dir, `~/.bob/plugins/x/plugin.json` (portable), `~/.bob/plugins/.tmp/`, `~/.gemini/extensions/y/gemini-extension.json`, `~/.copilot/installed-plugins/m/p/plugin.json`, project `.bob/plugins/z/plugin.json` → exactly those five with the right platforms); `test_inventory_cli_counts` (`--home` fake → `len(report["plugins"]) == 5`); `test_rules_explain_mf2`; `test_rules_explain_unknown_exits_2`; `test_card_command`.
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 24: End-to-end corpus, generated docs, README quick start

**Files:**
- Create: `scripts/fetch_corpus.py`, `scripts/gen_docs.py`, `python/tests/e2e/test_fixture_corpus.py`, `python/tests/e2e/test_public_corpus.py`, `python/tests/golden/*.json`, `docs/clients/*.md`, `docs/rules/*.md`, `python/tests/test_docs.py`
- Modify: `README.md` (real quick start), `Makefile` (`docs`, `corpus`)

**Behavior:**
- `fetch_corpus.py` clones, with `ingest.git.clone`, into `python/tests/corpus/.cache/` (git-ignored): `anthropics/claude-plugins-official`, `openai/plugins`, `github/awesome-copilot`, and the repo of each extension in a pinned list of 20 public Gemini extensions in `shared/data/gemini_corpus.txt`.
- `gen_docs.py` writes one page per profile (`docs/clients/<platform>[-<variant>].md`: manifests, component globs, variables, auto-run kinds, install roots) and one page per catalog rule (`docs/rules/<ID>.md`: title, severity, status, rationale, remediation, OWASP, references); `--check` exits 1 if the committed files differ.

- [ ] **Step 1: Failing tests:** `test_every_fixture_scans` (each dir under `tests/fixtures/plugins/` and `tests/fixtures/rules/*/*/` → exit code 0 or 1, JSON validates); `test_golden_json` (per plugin fixture, JSON equals `tests/golden/<name>.json` after replacing `generated_at`, `fetched_at`, `tool.version` and tmp paths with fixed placeholders); `test_docs_up_to_date` (`gen_docs.py --check` exits 0); `@pytest.mark.corpus test_public_corpus_builds` (every plugin in the fetched corpus builds without `NoPluginFound` or an exception, and every report validates).
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement**, generate docs and goldens. **Step 4: Run** `uv run pytest` → PASS; then `make corpus && uv run pytest -m corpus` → PASS (fix profiles if any public plugin fails to build).
- [ ] **Step 5: README quick start** with the real commands: `uvx pluginspector scan ./my-plugin --platform claude,bob`, `pluginspector inventory`, `pluginspector rules explain MF2`.
- [ ] **Step 6: Checkpoint.** Foundation done: tag-ready as `v0.0.1` (the maintainer tags; nothing is committed by the executor).
