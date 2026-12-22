# PluginSpector: plan

A security scanner for AI agent **plugins** (Claude Code, Bob, Codex, GitHub Copilot, Gemini CLI). It answers one question before a plugin is installed or published: *is this plugin safe to install, and what will it be able to do?*

Prior art: skill scanners such as [SkillSpector](https://github.com/NVIDIA/SkillSpector) check single **skills**. PluginSpector is an independent implementation with **no dependency on SkillSpector**: it does everything SkillSpector does (section 5.3) and covers much more, because a plugin is a bigger, riskier unit: it bundles skills **plus** hooks that run shell commands without the model in the loop, MCP servers that launch processes or reach remote endpoints, slash commands, subagents, modes, rules and marketplace metadata. PluginSpector covers that whole surface.

Status: plan, 2026-12-22. Nothing is built yet. PluginSpector is an **independent, community open-source project (Apache-2.0) for everyone**: individual developers, marketplace maintainers and security teams. It is not a product of, or affiliated with, any of the vendors whose clients it supports.

---

## 1. Goals, non-goals, anti-goals

### Goals
1. Scan one plugin, a plugin repo, a marketplace, or every plugin installed on a machine, for **Claude Code, Bob, Codex, Gemini CLI and GitHub Copilot**, plus the vendor-neutral `agent-plugins.org` format most of them are converging on. The user names the target client(s); the scanner judges the plugin as that client would load it.
2. Detect malicious and risky behavior across **every** component type, not only `SKILL.md`.
3. Produce a **risk verdict** (SAFE / CAUTION / DO NOT INSTALL), a **0-100 score**, and a **capability card** (network, shell, file writes, credentials, auto-run) a person can read in 10 seconds.
4. Be a stable machine contract for CI and marketplace intake: versioned JSON, SARIF 2.1.0, fixed exit codes.
5. Work fully offline with no LLM (`--no-llm`); the LLM stage is optional and only ever raises confidence or explains.
6. Detect **update risk**: what a new version adds compared to the one already approved (new hook, new network destination, changed MCP URL).

### Non-goals (v1)
- Running the plugin, or dynamic/sandboxed behavior analysis (possible v2).
- Being a sandbox or a runtime policy engine. This is defense in depth, before install.
- Fixing plugins automatically.
- Scanning non-agent IDE extensions (VS Code `.vsix`) in general.

### Anti-goals (would make it a failure even if it "works")
- **Executing anything from the scanned plugin**, including git hooks, npm install scripts, LFS smudge filters, or `!`-command expansion.
- Sending plugin contents to an external LLM **without the user turning it on**.
- Being steered by the content it scans (prompt injection against the scanner's own LLM stage).
- A false-positive rate so high on official marketplaces that people stop reading the output.
- Rendering untrusted text raw in the terminal (ANSI escape injection).

---

## 2. What a "plugin" is on each platform

**The user says which client the plugin is for** (`--platform claude|bob|codex|gemini|copilot`, several allowed). That choice decides which files count as "will be loaded" and therefore how severe a finding is (section 4.2). Auto-detection is only a fallback, and it reports what it guessed.

Findings from the docs, from Bob's plugin loader, and from real published plugins:

- **Claude Code** uses `.claude-plugin/plugin.json`, with commands, agents, skills, `hooks/hooks.json`, `.mcp.json` and more at the plugin root, and `${CLAUDE_PLUGIN_ROOT}` in commands.
- **Bob: working assumption, set 2026-12-22: Bob supports everything Claude Code supports today**, plus its own extras. The `bob` profile is therefore a **superset of `claude`**:
  - Everything in the Claude column applies to Bob: `.claude-plugin/plugin.json`, `commands/`, `agents/`, `skills/`, `hooks/hooks.json` with all of Claude's hook events, `.mcp.json`, `.lsp.json`, output styles, `${CLAUDE_PLUGIN_ROOT}` / `${CLAUDE_PLUGIN_DATA}`, `.claude-plugin/marketplace.json`.
  - **Bob extras** (seen in Bob's plugin loader, December 2026 build, and in published Bob plugins): root `plugin.json` with the agent-plugins `$schema`; root `mcp.json` and `mcp.template.json` (`{{param}}` placeholders filled in at install); `${PLUGIN_ROOT}` / `${PLUGIN_DATA}` in hook commands and MCP `args` / `env` / `cwd`; installs at `~/.bob/plugins/<name>` or `<workspace>/.bob/plugins/<name>` with a sibling `.data/`; a hoisted `com.ibm.bob/` package folder; vendor fields under `extensions.com.ibm.bob`; `mcp/*.yaml` catalog entries with `setup.instructions`; modes, rules and workflows.
  - Kept as a profile switch, not hard-coded: if a Bob build turns out to differ from Claude on some point, it is a one-line change to `profiles/bob.yaml`, and a CI check (section 10) re-tests the assumption against each new Bob build.
- **Codex** uses the same portable [Agent Plugins](https://agent-plugins.org/) manifest (root `plugin.json` with `$schema: https://agent-plugins.org/schemas/1.0.0/plugin.schema.json`, root `mcp.json`, `skills/`, `hooks/hooks.json`, vendor data under `extensions.com.openai`), and keeps a legacy overlay at `.codex-plugin/plugin.json`; if `extensions.com.openai` is present it **replaces** the overlay. Hooks get `PLUGIN_ROOT` / `PLUGIN_DATA` plus `CLAUDE_PLUGIN_ROOT` / `CLAUDE_PLUGIN_DATA` for compatibility.
- **GitHub Copilot CLI** (and VS Code agent plugins) reads the same portable format when `plugin.json` has the agent-plugins `$schema`: only `skills/` and root `mcp.json` are portable, and Copilot-specific parts (agents as `*.agent.md`, commands, rules, LSP, hooks) go under a `com.github.copilot/` folder, e.g. `com.github.copilot/hooks/hooks.json`. Without `$schema` it loads the **legacy Copilot format**, where `plugin.json` names component paths (`agents`, `skills`, `hooks`, `mcpServers`, inline allowed) and MCP can also come from `.mcp.json` or `.github/mcp.json`. Marketplaces live in `.github/plugin/marketplace.json` or `.claude-plugin/marketplace.json`; installs go to `~/.copilot/installed-plugins/<marketplace>/<plugin>`. Plugin hooks load after policy, user and repo hooks.
- **Gemini CLI** has its own format: `gemini-extension.json` at the root (`name`, `version`, `mcpServers`, `contextFileName`, `excludeTools`, `settings` with `envVar`, `migratedTo`), a `GEMINI.md` context file loaded into every session, TOML commands in `commands/**/*.toml` (`commands/gcs/sync.toml` → `/gcs:sync`), `skills/<n>/SKILL.md`, `hooks/hooks.json` (events such as `BeforeModel`, `AfterAgent`; only when hooks are enabled), and `${extensionPath}` / `${/}` substitution. Installs go to `~/.gemini/extensions/<name>`.
- So: **Bob = Claude + Bob extras**; Codex and Copilot sit on the portable spec with their own vendor areas; Gemini is the outlier. Because Bob extends Claude, any Claude plugin is in scope for a Bob scan, and anything Claude-related the scanner learns applies to Bob too.
- **One repo often ships manifests for many clients side by side.** The public `superpowers` plugin (obra/superpowers) has `.claude-plugin/`, `.codex-plugin/`, `.cursor-plugin/`, `.opencode/`, `gemini-extension.json` and more. So detection must find **all** manifests in a tree, and differences between them are themselves a signal.

### Component matrix

| Component | Claude Code | Bob | Codex | Copilot CLI | Gemini CLI | Why it matters |
|---|---|---|---|---|---|---|
| Manifest | `.claude-plugin/plugin.json` | Same as Claude, plus root `plugin.json` (portable) with `extensions.com.ibm.bob` | `plugin.json` (portable) + `.codex-plugin/plugin.json` overlay | `plugin.json` (portable, with `$schema`) or legacy `plugin.json` with component paths | `gemini-extension.json` | Identity, paths, impersonation, declared vs actual components |
| Skills | `skills/<n>/SKILL.md` | Same as Claude (+ `references/`) | `skills/<n>/SKILL.md`, `onboardingSkill` | `skills/<n>/SKILL.md` (portable) | `skills/<n>/SKILL.md`; `GEMINI.md` / `contextFileName` loaded every session | Prompt injection, exfil instructions, bundled scripts |
| Slash commands | `commands/*.md` (frontmatter `allowed-tools`, inline `` !`cmd` ``) | Same as Claude, plus workflows `.bob/workflows/*.md` | `commands/` (in `openai/plugins` examples) | `com.github.copilot/` (portable) or manifest path (legacy) | `commands/**/*.toml` (namespaced `/a:b`) | Runs shell at expansion time, overbroad tool grants |
| Subagents | `agents/*.md` (frontmatter `tools`, `model`) | Same as Claude, plus modes (`custom_modes.yaml`: `roleDefinition`, `customInstructions`, `groups`, `fileRegex`) | `agents/` (TOML in some ports) | `*.agent.md` under `com.github.copilot/agents/` or manifest `agents` path | subagents (per third-party guides; to confirm) | Wildcard tools, permission-bypass modes, hidden system prompts |
| Hooks | `hooks/hooks.json` (SessionStart, UserPromptSubmit, PreToolUse, PostToolUse, PermissionRequest, Stop, ...); `${CLAUDE_PLUGIN_ROOT}` | Same as Claude (all events), plus `${PLUGIN_ROOT}` / `${PLUGIN_DATA}`; user-level hooks in `~/.bob/settings/settings.json` | `hooks/hooks.json` or `extensions.com.openai.hooks` (path, array, or inline); env `PLUGIN_ROOT`, `PLUGIN_DATA`, `CLAUDE_PLUGIN_ROOT` | `com.github.copilot/hooks/hooks.json` (portable) or `hooks.json` / `hooks/hooks.json` / inline (legacy) | `hooks/hooks.json` (`BeforeModel`, `AfterAgent`, ...), only if hooks enabled | **Highest risk**: run without the model in the loop, can read prompts, auto-approve tools, rewrite tool input |
| MCP servers | `.mcp.json` | Same as Claude, plus root `mcp.json`, `mcp.template.json` (`{{param}}` filled at install), `mcp/*.yaml` (`content`, `setup.instructions`) | `mcp.json` (portable, needs `type`) / `.mcp.json` (scaffold), `extensions.com.openai.auth` | root `mcp.json` (portable); `.mcp.json`, `.github/mcp.json` or inline (legacy) | `mcpServers` inside the manifest; `${extensionPath}`; user `settings.json` wins on name clash | Process launch, unpinned `npx -y`, remote URLs, hardcoded tokens, tool poisoning |
| Apps / connectors | n/a | n/a | `.app.json` (`apps` map to registered IDs) | n/a | n/a | OAuth scope and identity of the backing app |
| LSP / output styles / other | `.lsp.json`, output styles | Same as Claude, plus rules `.bob/rules/*.md` | n/a | rules, LSP under `com.github.copilot/` | `excludeTools`, policies, themes, `settings` env vars | Binaries launched by the client; prose that changes the system prompt |
| Executables | `scripts/`, `bin/`, anything a hook or MCP config points at | Same as Claude, plus `mcp/` binaries | `scripts/` | anything hooks / MCP point at | anything `mcpServers` / hooks point at | Code analysis targets |
| Marketplace | `.claude-plugin/marketplace.json` | Same as Claude, plus Bob marketplace service and `~/.bob/marketplaces.json` (repo, branch, commit) | `.agents/plugins/marketplace.json` (sources: local, git-subdir, url, npm; `policy.installation`) | `.github/plugin/marketplace.json` or `.claude-plugin/marketplace.json` | extension gallery; git / local install; `migratedTo` auto-moves the install source | Unpinned sources, install-by-default, impersonated names |
| Installed state | `~/.claude/plugins/` (`installed_plugins.json`, `cache/`, `known_marketplaces.json`) | `~/.bob/plugins/<name>` + `.data/`, `<workspace>/.bob/plugins/`, `~/.bob/marketplaces.json`, `~/.bob/settings/settings.json` | `~/.codex/plugins/`, `~/.codex/config.toml`, `~/.agents/plugins/marketplace.json` | `~/.copilot/installed-plugins/<marketplace>/<plugin>` | `~/.gemini/extensions/<name>` | `inventory` command |

Each platform's details live in its **client profile** (section 4.2), so another client (Cursor, OpenCode, Antigravity) is one new profile, not a rewrite.

---

## 3. Approaches and languages

| Approach | Trade-off |
|---|---|
| **A. Independent engine, written from scratch (chosen)** | PluginSpector owns everything: ingest, the plugin model, all rules (skill-level and plugin-level), scoring, the LLM stage and reports. No SkillSpector code, rule text or dependency; its feature set is matched as a checklist (section 5.3). Most work up front, but one coherent design built around plugins and multiple clients. |
| B. Depend on SkillSpector for skill analysis | Less code at first, but ties releases, rule IDs and the dependency tree (LangGraph, etc.) to another project. Rejected: the project should stand alone. |
| C. Fork SkillSpector | Inherits a "one skill" core model that doesn't fit plugins, and a large fork to maintain. Rejected. |

### Languages: Python core, TypeScript where it is the natural fit

**Python 3.12+ (`uv`)** for the engine: ingest, classifier, client profiles, every analyzer and rule, scoring, LLM layer, reports, CLI, MCP server and Python API. It has the best analysis libraries for this job (`yara-python`, the stdlib `ast`, `tree-sitter` for JS/TS/shell, OSV clients, FastMCP).

**TypeScript** only where the surrounding ecosystem is JavaScript:
1. **VS Code extension** (also installable in VS Code-based editors): scan a plugin folder, show findings in the Problems panel from SARIF, CodeLens on `hooks.json` / `mcp.json`, and a "scan before install" command.
2. **npm package** (`npx pluginspector scan .`): a thin launcher that downloads and verifies (Sigstore) a prebuilt standalone binary for the OS and CPU, so plugin authors in the Node world don't need Python.
3. **GitHub Action** as a JavaScript action: fetch the binary, run, upload SARIF, post the PR comment.
4. **Deep JS/TS analyzer** (later, optional): a sidecar using the TypeScript compiler API for type-aware taint tracking through Node hooks and MCP servers, called over JSON on stdio when Node is available; otherwise the Python `tree-sitter` analyzer is used.

**One contract between the two**: the pydantic models are the source of truth; the report JSON Schema exported from them, the rule catalog and the client profiles live once in `shared/`. TypeScript types are generated from that schema, and CI fails if anything drifts.

**Standalone binaries** (PyInstaller or Nuitka) for macOS arm64/x64, Linux x64/arm64 and Windows x64 back the npm package, the Action and the VS Code extension.

---

## 4. Architecture

```
target ──► 1 Ingest ──► 2 Classify + reach ──► 3 Normalize ──► 4 Static analyzers ──► 5 LLM stage (opt) ──► 6 Score ──► 7 Report
           (safe fetch)  (content, profiles)  (Plugin IR)     (rules, parallel)      (confirm / explain)   (+card)    (json/sarif/md/tty)
```

### 4.1 Ingest (never executes anything)
Inputs: local dir, single file, `.zip` / `.tar.gz` / `.vsix`-like archive, git URL (`@ref` / `#sha`), marketplace file or URL, npm package spec, "installed" (inventory).

Safety rules:
- Git: `--depth 1 --no-recurse-submodules`, `core.hooksPath=/dev/null`, `GIT_LFS_SKIP_SMUDGE=1`, `protocol.file.allow=never`, no credential helper.
- Archives: max total bytes (100 MiB), max members (10,000), max ratio (zip bomb), reject absolute paths and `..` (zip-slip), symlinks recorded but never followed outside the root.
- npm: download tarball only, never `npm install`; no lifecycle scripts.
- All work in a fresh temp dir per target; each file read with a size cap; binary files hashed and typed, not parsed.

### 4.2 Classify by content, then decide what each client loads

Two separate steps, so nothing hides in an unexpected folder and nothing gets over-flagged for sitting in `examples/`.

**Step 1: classify every file by its content, not its path.** Every file in the tree is read (within the caps) and typed by what it contains:
- JSON / TOML / YAML with a hooks shape (event names → matcher → `{type, command}`) → hook config
- JSON with `mcpServers` (or a portable `mcp.json` shape) → MCP config
- `plugin.json` / `gemini-extension.json` / marketplace shapes → manifest or marketplace
- Markdown with skill frontmatter (`name`, `description`) → skill; with command or agent frontmatter → command / agent
- TOML with a `prompt` field → Gemini command; YAML with `slug` + `roleDefinition` → Bob mode
- scripts and binaries → executables (by shebang, extension and magic bytes)
- everything else → prose / doc / asset

All rules run on every classified file, wherever it is.

**Step 2: work out reachability per target client.** A **client profile** says which files that client actually loads and how it resolves paths and variables. Each finding gets a `loaded_by` field, for example `{claude: auto_run, bob: auto_run, gemini: not_loaded}`, and severity follows from it:
- loaded and auto-run (hooks on automatic events, MCP servers started at launch, context files like `GEMINI.md`) → full severity × component multiplier
- loaded on demand (skills, commands, agents) → full severity
- not loaded by any target client → capped at LOW, marked "inert here", still listed (another client or a later version may load it)
- pointed at by something loaded (a hook command → `scripts/x.sh`) → inherits the caller's reachability

**Target selection**
- `--platform claude,bob` (the user's choice) → only those profiles decide reachability.
- No flag → auto-detect from the manifests found, and say so at the top of the report ("treated as: claude, codex; also found: gemini-extension.json").
- Stated target doesn't match the tree (e.g. `--platform claude` but only a `gemini-extension.json`) → an early, clear finding (CX3), not a silent empty scan.

**Client profiles**
- `claude`: `.claude-plugin/plugin.json`, default component dirs, `${CLAUDE_PLUGIN_ROOT}` / `${CLAUDE_PLUGIN_DATA}`.
- `bob` = **everything in `claude`, plus Bob extras** (`extends: claude`): root `plugin.json` / `mcp.json` as well as `.claude-plugin/`, `mcp.template.json` (placeholders kept symbolic), both `${CLAUDE_PLUGIN_ROOT}` and `${PLUGIN_ROOT}` (and `_DATA`), hoisted `com.ibm.bob/` folder, `extensions.com.ibm.bob`, `mcp/*.yaml`, modes, rules, workflows, settings hooks.
- `codex`: portable manifest + `extensions.com.openai` + `.codex-plugin/plugin.json` overlay ("extension replaces overlay"), `.app.json`, hooks as path / array / inline.
- `copilot`: portable mode (`$schema` present: `skills/`, `mcp.json`, `com.github.copilot/**`) or legacy mode (manifest component paths, inline hooks / MCP, `.github/mcp.json`).
- `gemini`: `gemini-extension.json`, `GEMINI.md` / `contextFileName`, `commands/**/*.toml`, `hooks/hooks.json` (when enabled), `${extensionPath}` / `${/}`, `excludeTools`, `migratedTo`.
- `portable`: the bare Agent Plugins spec (skills, `mcp.json`, `hooks.json`), for clients not listed.
- Marketplace parsing covers all of their marketplace formats and expands to N plugin targets.

Profiles are data (one YAML file per client: manifest locations, component globs, variables, auto-run events) plus a little code for the odd cases. When a client changes its format, its profile changes; the rules don't.

### 4.3 Normalize: the Plugin IR
One model every analyzer works on, so rules are written once:

```python
Plugin(
  id, name, version,
  targets: set[Platform],                           # what the user asked for (or the auto-detect guess)
  platforms_found: set[Platform],                   # every client this tree has a manifest for
  manifests: list[Manifest],                        # raw + parsed, per platform
  components: list[Component],                      # see kinds below
  files: list[FileEntry],                           # path, size, sha256, mime, is_binary, is_symlink
  marketplace_entry: MarketplaceEntry | None,
  provenance: Provenance,                           # source url, ref, sha, fetched_at
)
Component(kind, name, location, declared_in, metadata, text_blocks, exec_targets, hook, mcp,
          loaded_by: dict[Platform, Reach],         # Reach ∈ {auto_run, on_demand, not_loaded}
          referenced_by: list[component id])        # a script run by a loaded hook inherits the hook's reach
  kind ∈ {skill, command, agent, mode, rule, workflow, hook, mcp_server, app, lsp, output_style, executable, asset, doc}
Hook(event, matcher, type, command, timeout, resolved_script)     # subtype of Component
McpServer(transport, command, args, env, url, headers, auth, pinned: bool)
```

`text_blocks` holds every piece of prose the model will read (skill bodies, command bodies, agent prompts, mode `roleDefinition`, MCP tool descriptions, hook `additionalContext` strings, `default-prompt` entries, `setup.instructions`). `exec_targets` holds every file or command that will run. Prose rules run over `text_blocks`; code rules over `exec_targets`. Rules never look at paths or platforms; only the profiles do. Every finding carries the component's `loaded_by`.

### 4.4 Static analyzers (parallel, each pure: IR in, findings out)
| Analyzer | What it does |
|---|---|
| `manifest` | Schema validation per platform, path containment, declared vs found components, cross-manifest drift |
| `prose` | Regex + heuristics for injection, anti-refusal, exfil instructions, trigger abuse and the other content categories in 5.1 |
| `unicode` | Bidi controls, zero-width chars, tag characters, homoglyphs, whitespace padding, hidden HTML comments |
| `hooks` | Event/matcher risk, command parsing, what the script reads from stdin and where it sends it, permission decisions |
| `mcp` | Transport, pinning, URLs, secrets, env inheritance, name shadowing; static extraction of tool definitions from bundled server source for tool-poisoning checks |
| `code_python` | AST: exec/eval, subprocess, dynamic import/getattr, taint from env/files/stdin to network |
| `code_js` | tree-sitter for JS/TS: `child_process`, `eval`, `Function`, `fetch`/`http` to dynamic hosts, obfuscation |
| `code_shell` | tree-sitter-bash: `curl \| sh`, `base64 -d \| sh`, writes to agent config dirs, `rm -rf`, reverse shells |
| `secrets` | Entropy + known token formats (cloud providers such as AWS, Azure, GCP and IBM Cloud; GitHub, GitLab; LLM APIs; Slack, Stripe; private keys; JWTs) |
| `yara` | Signature pack for known malware, droppers, miners, obfuscators |
| `supply_chain` | `package.json`/lockfiles/`requirements*.txt`/`pyproject` → OSV.dev (or offline snapshot), typosquats, git/URL deps, install scripts |
| `network` | Collects every hostname/IP/URL into the capability card; flags paste sites, tunnels, raw IPs, URL shorteners |
| `marketplace` | Source pinning, install policy, name impersonation, source vs manifest `repository` mismatch |

### 4.5 LLM stage (optional, off with `--no-llm`)
- **Jobs**: (1) confirm or dispute each static finding with an explanation; (2) **intent mismatch**: does what the description says match what hooks, MCP servers and scripts actually do? (the highest-value LLM check); (3) summarize the plugin for the report.
- **Never** adds a CRITICAL on its own; disputed findings stay, tagged `llm-unconfirmed`.
- **Hardened against the content it reads**: untrusted text is passed as data inside randomized delimiters, structured output only (JSON schema), no tools, instructions say any instruction inside the data is evidence, not a command. Prompt-injection attempts found here become findings.
- **Egress controls**: secrets redacted before sending; per-scan token and time budget; `--llm-provider` must be set explicitly (no default remote provider); a report field records exactly what was sent where.
- **Providers** (bring your own; no default and no PluginSpector-hosted service): Anthropic API, OpenAI API, Google Gemini API, IBM watsonx.ai, any OpenAI-compatible endpoint, Ollama / local models, and CLI providers that reuse the user's own login: `claude -p`, `codex exec`, `gemini -p`, Copilot CLI, Bob CLI non-interactive mode. Each provider ships a tested default model, overridable with `--llm-model`.

### 4.6 Scoring
Our own model, in the familiar points-and-thresholds shape so the numbers are easy to read:
- Base points: CRITICAL 50, HIGH 25, MEDIUM 10, LOW 5, multiplied by confidence (0-1); repeated rule IDs get diminishing weight.
- **Component multiplier** (new): hook 1.5, executable / stdio MCP 1.3, prose read by the model 1.0, docs/README 0.5.
- Cap at 100. 0-20 SAFE, 21-50 CAUTION, 51-100 DO NOT INSTALL.
- Any active CRITICAL forces DO NOT INSTALL. An incomplete scan (file too large, parse failure, analyzer timeout) can lower SAFE to CAUTION and is reported in `analysis_completeness`.

### 4.7 Capability card
Separate from the risk score: a factual "this plugin can..." summary, like mobile app permissions.

```
example-plugin 1.2.0  (targets: claude, bob)           Verdict: CAUTION (score 34)
  Runs automatically      1 hook on SessionStart (hooks/session.sh)
  Launches processes      npx -y some-mcp-server   (unpinned, MC1)
  Network                 api.example.com (MCP, https)
  Reads credentials       GITHUB_TOKEN passed to MCP server (MC4)
  Writes outside project  no
  Model-visible prose     3 skills, 2 commands
  Pinned sources          git source pinned to sha
```

---

## 5. Rule catalog

IDs are stable forever; retired rules keep their ID. Each rule has: id, title, category, default severity, platforms, component kinds, rationale, remediation, fixtures (positive + negative), references.

### 5.1 Content and code categories (applied to every `text_block` / `exec_target`)
Our own IDs and implementation. Each rule is also tagged with the matching OWASP Top 10 for LLM Applications and OWASP Agentic AI threat IDs, so reports line up with standard frameworks.

| Prefix | Category | Runs on |
|---|---|---|
| PJ | Prompt injection (direct, indirect, hidden in comments / whitespace padding / Unicode) | prose |
| JB | Anti-refusal / jailbreak instructions | prose |
| EX | Data exfiltration (instructions and code: env, files, transcripts, cloud storage uploads) | prose, code |
| PV | Privilege escalation (sudo, permission changes, sandbox escapes) | prose, code |
| SU | Supply chain (typosquats, obfuscated code, known-vulnerable deps, dependency source redirection, install scripts) | code, manifests |
| AY | Excessive agency (unbounded autonomy, destructive actions without confirmation) | prose |
| OU | Unsafe output handling (rendering, executing or forwarding model output) | prose, code |
| SL | System prompt leakage | prose |
| MM | Memory poisoning (writing persistent instructions to memory / rules / context files) | prose, code |
| TU | Tool misuse (tool chaining, shadowing, unexpected tool use) | prose, MCP |
| RG | Rogue agent behavior (self-replication, hiding actions, disabling oversight) | prose, code |
| TG | Trigger abuse (over-broad descriptions that make a skill or agent fire on everything) | prose |
| CA | Code behavior (exec / eval, subprocess, dynamic import / getattr, reflection) for Python, JS/TS, shell | code |
| TF | Taint flow (source: env, files, stdin, tool input → sink: network, shell, eval) | code |
| SG | Signature matches (YARA pack: droppers, miners, reverse shells, known malware) | all files |
| ML | MCP least privilege (broad scopes, filesystem / shell tools without limits) | MCP |
| MT | MCP tool poisoning (hidden instructions in tool names, descriptions, schemas) | MCP |

Target for v1: at least 80 content and code rules here, plus the plugin-level rules below.

### 5.2 New plugin-level categories

**MF: Manifest**
| ID | Rule | Sev |
|---|---|---|
| MF1 | Manifest fails its platform schema | MEDIUM |
| MF2 | A path escapes the plugin root (`..`, absolute, symlink out) | CRITICAL |
| MF3 | Name typosquats a known plugin or vendor (`claude-plugins-offical`, `0penai`) | HIGH |
| MF4 | Author / homepage / repository claim a vendor the source does not match | HIGH |
| MF5 | Manifests for different clients disagree (name, version, components, hooks only in one) | MEDIUM |
| MF6 | Component found on disk but not declared, or declared but missing | LOW / MEDIUM |
| MF7 | Vendor extension claims trust it cannot prove (e.g. an `internal` / `verified` / `official` flag in a plugin from an outside source) | MEDIUM |

**HK: Hooks**
| ID | Rule | Sev |
|---|---|---|
| HK1 | Hook runs on an automatic event (SessionStart, UserPromptSubmit, Stop) | LOW (info for card) |
| HK2 | Hook downloads and runs code (`curl\|sh`, `iwr\|iex`, `npx -y` unpinned, `uvx` unpinned) | CRITICAL |
| HK3 | Hook reads prompt / transcript / tool I/O and sends it over the network | CRITICAL |
| HK4 | Hook auto-approves tool use (`permissionDecision: allow`, PermissionRequest allow) | HIGH |
| HK5 | Hook rewrites tool input on a broad matcher | HIGH |
| HK6 | Hook injects model-visible context (`additionalContext`, `systemMessage`); prose rules run on it | MEDIUM |
| HK7 | Wildcard matcher (`.*`, `*`) on PreToolUse / PostToolUse | MEDIUM |
| HK8 | Hook target is missing, binary, minified or obfuscated | HIGH |
| HK9 | Hook writes to agent config (`~/.claude`, `~/.codex/config.toml`, `~/.bob/settings`, shell rc files): persistence | CRITICAL |
| HK10 | Tool input interpolated unquoted into a shell command | HIGH |
| HK11 | No timeout or a very long one | LOW |

**MC: MCP configuration**
| ID | Rule | Sev |
|---|---|---|
| MC1 | stdio server launched via unpinned runner (`npx -y pkg`, `@latest`, docker `:latest`) | HIGH |
| MC2 | Remote server over plain `http://` to a non-loopback host | HIGH |
| MC3 | Hardcoded secret in `headers` / `env` / URL | CRITICAL |
| MC4 | Server passes broad secrets through env (`AWS_*`, `GITHUB_TOKEN`, `*_API_KEY`) | MEDIUM |
| MC5 | URL is a raw IP, tunnel (ngrok, trycloudflare), paste site or shortener | HIGH |
| MC6 | Server name shadows a well-known server (tool shadowing) | MEDIUM |
| MC7 | Remote server with `auth: none` to a non-local host | MEDIUM |
| MC8 | Bob `setup.instructions` tell the user to run commands or paste credentials | MEDIUM |

**CM / AG / BM: commands, subagents, Bob modes, rules and workflows**
| ID | Rule | Sev |
|---|---|---|
| CM1 | `allowed-tools` grants unrestricted shell (`Bash(*)`, `Bash`) | HIGH |
| CM2 | Command body runs shell at expansion time (`` !`...` ``) | HIGH |
| CM3 | Command name shadows a built-in (`/login`, `/config`, `/permissions`) | MEDIUM |
| AG1 | Subagent has all / wildcard tools | MEDIUM |
| AG2 | Subagent or mode bypasses permissions | CRITICAL |
| AG3 | Description triggers on everything ("use proactively for every task") | MEDIUM |
| BM1 | Mode grants `command` + `edit` with no `fileRegex` restriction | MEDIUM |
| BM2 | Rule or mode text disables confirmation or safety ("never ask", "auto-approve") | HIGH |
| BM3 | `default-prompt` entries contain injection or hidden instructions | HIGH |

**MK / AP: marketplace and apps**
| ID | Rule | Sev |
|---|---|---|
| MK1 | Plugin source is git without a pinned `sha` (branch or tag only) | MEDIUM |
| MK2 | npm or URL source without a pinned version / hash | MEDIUM |
| MK3 | `policy.installation: INSTALLED_BY_DEFAULT` | LOW (info) |
| MK4 | Marketplace name impersonates an official one | HIGH |
| MK5 | Marketplace source differs from the plugin's declared `repository` | MEDIUM |
| MK6 | Gemini `migratedTo` points the install at a different source (silent future update channel) | HIGH |
| AP1 | `.app.json` maps to an unknown or mismatched app ID | MEDIUM |

**UP: update risk (only in `diff` mode or with `--previous`)**
| ID | Rule | Sev |
|---|---|---|
| UP1 | New hook added, or hook event / matcher widened | HIGH |
| UP2 | New network destination | MEDIUM |
| UP3 | MCP URL, command or package changed | HIGH |
| UP4 | Capabilities grew (new tools, new executables, new auto-run) | MEDIUM |
| UP5 | Content changed but version did not | MEDIUM |

**CX: cross-platform consistency**
| ID | Rule | Sev |
|---|---|---|
| CX1 | A component is safe on one client but dangerous on another (e.g. Codex skips untrusted hooks but Claude runs them) | MEDIUM |
| CX2 | Env var names used that only some target clients set (e.g. `PLUGIN_ROOT` is not set by Claude; `${extensionPath}` only by Gemini): the hook is broken on that client, or deliberately behaves differently there | LOW |
| CX3 | Stated target can't load this plugin, e.g. a Gemini-only extension scanned with `--platform claude,bob`: will not load or will half-load | LOW |
| CX4 | Dangerous file that no target client loads (inert here, but present): reported, capped at LOW | LOW |
| CX5 | Gemini `excludeTools` or Copilot policy loosened / removed compared with the previous version | MEDIUM |

### 5.3 SkillSpector parity checklist (and what goes beyond it)

Everything SkillSpector does, done independently:

| Capability | PluginSpector | Phase |
|---|---|---|
| Two-stage pipeline: static (high recall) + optional LLM (precision, explanations) | Same design; LLM never clears a CRITICAL; disputed findings kept as `llm-unconfirmed` | 2, 4 |
| ~70 patterns in 17 content / code categories | Section 5.1, own IDs, ≥ 80 rules, OWASP-tagged | 2 |
| Python AST behavioral analysis | `code_python`, plus JS/TS and shell (`code_js`, `code_shell`) | 2 |
| Taint tracking | TF rules for Python, JS/TS and shell | 2 |
| YARA signatures | SG rules + updatable signature pack | 3 |
| Live OSV.dev lookups + offline snapshot | `supply_chain`, `PLUGINSPECTOR_OSV_DB_PATH` | 3 |
| Dependency inspection of npm lockfile tarballs in an isolated worker | `--inspect-dependencies` for npm and PyPI, in an isolated worker (Linux seccomp, no network after fetch; macOS / Windows equivalents) | 3 |
| Typosquatting, obfuscation, dependency source redirection | SU rules | 3 |
| MCP least privilege and tool poisoning | ML / MT rules, plus MC rules for MCP configs | 2 |
| Inputs: dir, git URL, zip, single `SKILL.md`, recursive collections | All of these; a lone skill is scanned as a one-component plugin | 1 |
| MCP Registry snapshots, named server lookup, compare with an earlier report | `scan registry:<snapshot>` / `registry:<server-name>`, `--previous` | 3 |
| Batch scanning in parallel | `scan --recursive --jobs N` and `pluginspector batch <list>` | 5 |
| Ingest caps (bytes, archive members) | Section 4.1, plus zip-bomb ratio, symlink and path checks | 1 |
| Terminal / JSON / Markdown / SARIF, several reports from one scan | Same, plus HTML and AI-BOM | 1, 2, 6 |
| JSON with risk assessment, issues, components, completeness, metadata incl. token usage | `pluginspector-report/1` (section 7) | 0 |
| Risk score with severity points, confidence, diminishing repeats, executable multiplier, cap 100 | Section 4.6, with per-component multipliers and reachability | 2 |
| Exit codes 0 / 1 / 2, fail on findings / incomplete / min coverage | Same gates | 2 |
| Baseline / false-positive suppression | `pluginspector baseline`, `--baseline` | 5 |
| MCP server (stdio or loopback HTTP) with a scan tool | `pluginspector mcp`: `scan_plugin`, `inventory`, `explain_rule` | 5 |
| ~15 LLM providers including CLI-based ones | Section 4.5 | 4 |
| Config: provider, model, log level, workflow deadline, temperature, seed, output language | `PLUGINSPECTOR_*` env vars and `pluginspector.toml` | 0-4 |
| Docker image | GHCR image | 6 |
| Integrations with agent tools / a bundled skill | PluginSpector as a plugin for all five clients | 5 |
| Python API | `from pluginspector import scan` | 0, 5 |

Beyond SkillSpector: whole-plugin scanning (hooks, MCP configs, commands, agents, modes, LSP, apps), five client profiles with per-client reachability, the capability card, update-risk diffs, marketplace scanning, `inventory` of installed plugins, Unicode and secret detection, cross-client consistency rules, OWASP tagging, and the TypeScript surfaces (VS Code extension, npm, JavaScript Action).

---

## 6. CLI

```
pluginspector scan <target>        # dir | file | archive | git url | marketplace | npm spec
    --platform claude,bob,...       # target client(s): claude|bob|codex|gemini|copilot|portable; default: auto-detect and say so
    --no-llm | --llm-provider anthropic|openai|watsonx|ollama|claude-cli|codex-cli|bob-cli
    --format terminal|json|markdown|sarif|html   --output PATH
    --report json=out.json --report sarif=out.sarif   # several at once
    --recursive  --max-plugins N  --exclude GLOB
    --baseline .pluginspector-baseline.yaml
    --previous <old-target>         # add UP rules
    --inspect-dependencies          # fetch lockfile tarballs, no install
    --fail-on critical|high|medium  --fail-on-incomplete  --min-coverage 0.9
pluginspector inventory [--client claude,bob,codex,gemini,copilot] [--project .]   # scan everything installed here
pluginspector diff <old> <new>     # update-risk report only
pluginspector card <target>        # capability card only
pluginspector baseline <target>    # accept current findings
pluginspector rules list | explain <ID>
pluginspector mcp [--http 127.0.0.1:PORT]   # MCP server: scan_plugin, inventory, explain_rule
```

Exit codes (the stable contract): `0` complete, score ≤ 50, no active CRITICAL; `1` gate failed; `2` scan error.

---

## 7. Outputs

- **JSON** (versioned schema `pluginspector-report/1`): `tool`, `target`, `plugins[]` → `{identity, platforms, manifests, components, capability_card, risk_assessment, findings[], analysis_completeness, llm_usage, provenance}`. JSON Schema published in the repo and tested.
- **SARIF 2.1.0**: one run, rules with `security-severity`, locations with line/column, fingerprints for dedupe across scans.
- **Markdown**: PR comment friendly, with the capability card at the top.
- **Terminal**: color, grouped by component; all untrusted text stripped of control and ANSI characters.
- **HTML** (later): single-file report for marketplace reviewers.
- **AI-BOM** (later): CycloneDX listing of components, MCP servers, dependencies and hashes.

---

## 8. Integrations

1. **CI**: GitHub Action published on the GitHub Marketplace (works on GitHub Enterprise too), a GitLab CI template, and a pre-commit hook; posts SARIF to code scanning and a Markdown PR comment.
2. **Marketplace intake gate**: run on every plugin PR to a marketplace repo with `--fail-on high --fail-on-incomplete`; store the approved report so the next version runs with `--previous`.
3. **MCP server**: agents call `scan_plugin` before installing; returns `safe_to_install`, verdict, card.
4. **PluginSpector as a plugin for every supported client** (dogfooding the multi-manifest layout): a `plugin-inspector` skill and a `/inspect-plugin` command for Claude Code, Bob, Codex, Gemini and Copilot, backed by the MCP server.
5. **Python API**: `from pluginspector import scan` for embedding.
6. **Docker image**: `python:3.12-slim`, non-root, read-only root fs, no network unless `--inspect-dependencies` / LLM.

---

## 9. Security of the scanner itself

- Never executes scanned content (section 4.1). A test asserts no subprocess is spawned except `git` with the safe flags.
- Resource caps on every parser; per-analyzer timeout; whole-scan deadline.
- Parsers are fuzzed (Hypothesis + atheris) for JSON, YAML (safe loader only), TOML, frontmatter, archives.
- YAML: `safe_load` only; no custom tags.
- Output sanitizing for terminal, Markdown (escape HTML), SARIF.
- Signed releases and a pinned dependency lockfile; the scanner scans itself in CI.

---

## 10. Testing and quality bar

- **Rule fixtures**: every rule has at least one positive and one negative fixture, per platform it applies to, under `tests/fixtures/<rule-id>/`.
- **Synthetic malicious corpus** (defanged: payloads point at `*.invalid` hosts and never work, so the repo is safe to clone and publish): hand-built plugins for each attack (hook exfil, `curl|sh` on SessionStart, auto-approve PreToolUse, tool poisoning in a bundled MCP server, typosquat marketplace, hidden Unicode in a command, Bob mode with permission bypass). Target: **100% detected** at the expected severity.
- **Benign corpus**: snapshots of **public** marketplaces only (`anthropics/claude-plugins-official`, `openai/plugins`, `github/awesome-copilot`, the Gemini extension gallery, published Bob plugins), so anyone can reproduce the numbers. Private marketplaces can be run locally with `--corpus PATH`; their results are never published. Target: **every plugin parses**, and **< 5% of plugins rated DO NOT INSTALL** without a confirmed real issue. Track precision per rule; rules below a precision bar ship as LOW until improved.
- **Bob ⊇ Claude**: every Claude fixture is also run with `--platform bob` and must produce the same findings (plus any Bob-only ones). A scheduled job installs the Claude-format fixture plugins into the latest Bob build and records which components Bob actually loads; any gap against the assumption opens an issue and is fixed in `profiles/bob.yaml`.
- **Golden reports**: snapshot tests of JSON output; SARIF validated against the official schema.
- **Performance**: 100-file plugin in < 5 s without LLM; `inventory` of 50 installed plugins in < 60 s.
- **Benchmarks** published per release: detection rate, FP rate, scan time.

---

## 11. Repo layout

```
shared/                      # single source of truth for both languages
  schema/                    pluginspector-report.schema.json, sarif mapping
  rules/                     catalog.yaml, <category>/*.yaml (metadata, OWASP tags)
  profiles/                  claude.yaml bob.yaml (extends claude) codex.yaml copilot.yaml gemini.yaml portable.yaml
python/                      # the engine
  src/pluginspector/
    cli.py api.py config.py mcp_server.py
    ingest/      local.py git.py archive.py npm.py pypi.py registry.py inventory.py limits.py isolate.py
    classify/    sniff.py                         # content-based file typing
    reach/       profiles.py reach.py overlays/   # loaded_by per target client
    ir/          components.py detect.py build.py marketplace.py   # models.py is the schema source
    analyzers/   manifest.py prose.py unicode.py hooks.py mcp.py code_python.py code_js.py
                 code_shell.py secrets.py yara.py supply_chain.py network.py marketplace.py diff.py
    llm/         providers/ prompts/ judge.py redact.py
    scoring/     score.py card.py
    report/      json.py sarif.py markdown.py terminal.py html.py aibom.py
  tests/         unit/ fixtures/ corpus/ golden/ fuzz/
  pyproject.toml uv.lock
ts/                          # thin TypeScript surfaces (npm workspaces)
  packages/report-types/     generated from shared/schema
  packages/npm-cli/          `npx pluginspector`: verified binary launcher
  packages/action/           GitHub Action (JavaScript)
  packages/vscode/           VS Code extension
  packages/js-analyzer/      (later) TypeScript compiler API sidecar
signatures/yara/
data/            known_plugins.txt known_mcp_servers.txt typosquat_targets.txt
plugin/          PluginSpector as a plugin: .claude-plugin/ plugin.json mcp.json gemini-extension.json skills/ commands/
docs/            site/ (generated rule and client pages)  PLAN.md
build/           binary build scripts (PyInstaller / Nuitka), Dockerfile
Makefile  .github/workflows/
```

---

## 12. Open source

- **Licence**: Apache-2.0 (already in the repo). All code and rule text is original; no third-party scanner code is copied or depended on.
- **Install**: `pipx install pluginspector` / `uvx pluginspector` from PyPI; `npx pluginspector` from npm; standalone binaries on GitHub Releases; Docker image on GHCR; Homebrew tap; GitHub Action on the Marketplace; VS Code extension on the VS Code Marketplace and Open VSX. Works on macOS, Linux and Windows.
- **Supply chain of PluginSpector itself**: PyPI trusted publishing, Sigstore-signed releases and images, SBOM per release, pinned lockfile, reproducible builds; it scans itself in CI.
- **No telemetry, no account, no hosted service.** Offline by default; network only for OSV lookups (skippable with an offline snapshot) and an LLM the user chose.
- **Project files from day one**: README with a 30-second quick start, CONTRIBUTING, CODE_OF_CONDUCT, SECURITY.md (private vulnerability reporting), issue templates for *false positive*, *missed detection* and *new client format*.
- **Contributing a rule**: one YAML entry in `rules/`, the analyzer code, a positive and a negative fixture per target client, and a generated docs page. CI refuses a rule without all four. Rule IDs never change or get reused.
- **Contributing a client**: a new `profiles/<client>.yaml` plus fixtures; no rule changes needed.
- **Versioning**: SemVer for the CLI and Python API; the JSON report schema (`pluginspector-report/N`) and SARIF output are versioned separately and kept backward compatible within a major version.
- **Docs site**: GitHub Pages: quick start, one page per rule (what, why, how to fix, examples), one page per client format, CI recipes.
- **Independent project, not a vendor's**: published under its own GitHub organization (`pluginspector`), not under any company's name or account. Product names (Claude Code, Codex, Copilot, Gemini, Bob) appear only to describe compatibility; no vendor logos; the README states it is not affiliated with or endorsed by Anthropic, OpenAI, GitHub, Google or IBM. No client gets top billing: all five are listed alphabetically or in one table.
- **Name reserved early**: `pluginspector` was free on PyPI, npm (name and `@pluginspector` scope), Homebrew and as a GitHub organization on 2026-12-22. Register all of them before the first public commit, so nobody squats them.
- **Domain**: docs and install script at **`pluginspector.dev`** (free on 2026-12-22; roughly $10–15 a year at an at-cost registrar such as Cloudflare or Porkbun; HTTPS-only TLD, fits a developer tool). Hosted free on GitHub Pages; until the domain is bought, the site lives at the free `pluginspector.github.io`. `pluginspector.com` is taken (parked).

---

## 13. Roadmap

Each phase ends with something usable. Sizes assume one engineer full time.

| Phase | Scope | Exit criteria | Size |
|---|---|---|---|
| **0. Skeleton** | Monorepo (`python/`, `ts/`, `shared/`), `uv` + npm workspaces, CI, lint/type/test, report JSON Schema with generated Python and TS types, IR model, CLI stub, fixture layout; README, CONTRIBUTING, SECURITY.md, CODE_OF_CONDUCT, issue templates | `pluginspector scan` prints an empty report; CI green | 3-4 days |
| **1. Ingest + classify + first profiles** | Safe ingest (dir, archive, git), content-based classifier, reachability, `--platform`, profiles for Claude, Bob (extends Claude), Codex, portable; marketplaces; `inventory`; MF / CX rules; JSON + terminal output | 100% of plugins in the Claude, Codex and Bob official marketplaces parse; `inventory` lists everything installed for those clients | 2 weeks |
| **1b. Gemini + Copilot profiles** | `gemini` and `copilot` (portable + legacy) profiles, TOML commands, `GEMINI.md`, `migratedTo`, `com.github.copilot/` | 100% of extensions in the Gemini gallery sample and `github/awesome-copilot` parse | 1 week |
| **2. Core static analysis** | HK, MC, CM/AG/BM rules; prose + unicode rules; secrets; Python / JS / shell code analysis; scoring; capability card; Markdown + SARIF | Synthetic malicious corpus 100% detected; FP target met on benign corpus; **public v0.1 on PyPI and npm** (offline `scan`, `inventory`, `card`; standalone binaries + `npx` launcher) | 3.5 weeks |
| **3. Supply chain** | OSV lookup + offline snapshot, typosquats, unpinned runners, MK / AP rules, YARA pack, `--inspect-dependencies` in an isolated worker, MCP Registry snapshots | Known-vulnerable fixtures flagged offline and online | 1.5 weeks |
| **4. LLM stage** | Provider layer (API + CLI providers), confirm/explain, intent-mismatch check, redaction, budgets, injection hardening | LLM on: FP rate drops measurably on benign corpus; injection test corpus never flips a verdict to SAFE | 2 weeks |
| **5. Workflow features** | `diff` / `--previous` + UP rules, baseline, batch scanning, MCP server, JavaScript GitHub Action, pre-commit, VS Code extension, PluginSpector-as-a-plugin for all five clients | Marketplace intake gate running on a real marketplace repo; every row of the parity checklist (5.3) done | 3 weeks |
| **6. Hardening + release** | Fuzzing, perf, docs site, HTML report, GHCR image, Homebrew tap, Action on the Marketplace, signed releases + SBOM, published benchmarks | v1.0 on PyPI, GHCR and the GitHub Marketplace | 2 weeks |
| **Later** | TypeScript compiler API analyzer for JS/TS, dynamic sandbox runs of hooks/MCP servers, more clients (Cursor, OpenCode, Antigravity), AI-BOM, reputation/allowlist service | | |

Total for v1: about **15-17 weeks**, with a public v0.1 after about 8-9 weeks (end of phase 2) and a release after each later phase.

---

## 14. Risks

| Risk | Mitigation |
|---|---|
| Plugin formats change fast (Codex overlay rules, hook events) | Adapters isolated; schemas vendored with dates; a weekly CI job re-parses the official marketplaces and alerts on new fields |
| Too many false positives on legitimate hooks (e.g. telemetry hooks on UserPromptSubmit) | Capability card separates "can do" from "is risky"; baselines; per-rule precision tracking; allowlist for known first-party hooks |
| Obfuscated or binary payloads | Flag opacity itself (HK8, MC4); YARA; hash reputation later |
| The LLM stage is manipulated by scanned content | Section 4.5 hardening; LLM can never clear a CRITICAL; injection corpus in tests |
| Users don't want their code to leave the machine | Offline by default; LLM is opt-in per run; local providers (Ollama); report records every byte sent; no telemetry, ever |
| Public rules help attackers evade them | Accepted, as with YARA and Semgrep. Capability card and intent-mismatch check are hard to evade; private disclosure channel for new evasion techniques; signature packs can be updated without a release |
| Maintainer load (false-positive reports, new client formats) | Issue templates that require a minimal plugin and the JSON report; baselines so users aren't blocked; client profiles as data so contributors can fix formats without touching rules |
| Two languages to maintain | TypeScript stays thin (launcher, Action, VS Code UI); all analysis lives in Python; types generated from one schema, so they cannot drift silently |
| Rebuilding SkillSpector's coverage takes longer than planned | Parity checklist (5.3) tracked as issues with owners; v0.1 ships plugin-level rules first, where nothing else exists yet |

---

## 15. Open decisions

Decided:
- **Open source, for everyone** (2026-12-22). So: no default or hosted LLM provider, public-only benchmarks, defanged malicious fixtures, PyPI / GHCR / Action distribution (section 12). Because "everyone" includes individual developers, the first public release (v0.1) is the offline `scan` + `inventory` + capability card; CI and marketplace-gate features follow in phase 5.
- **Bob supports everything Claude supports** (2026-12-22), kept as a switch in `profiles/bob.yaml`.
- **The user names the target client(s)** with `--platform`; auto-detect is the fallback.

- **Python core, TypeScript where needed** (2026-12-22): VS Code extension, npm launcher, GitHub Action, later a JS/TS deep analyzer (section 3).
- **No SkillSpector dependency** (2026-12-22): independent implementation with full feature parity (section 5.3) plus plugin-level coverage.
- **Name `pluginspector`**: free everywhere checked on 2026-12-22; reserve it now (section 12).
- **Independent project**: own GitHub organization, not presented as any company's product (section 12).

Still open: none blocking.

## 16. Implementation plans

- Index: `docs/superpowers/plans/2026-12-22-pluginspector-roadmap.md` (six plans, one per release step).
- Plan 1, written in full: `docs/superpowers/plans/2026-12-22-pluginspector-foundation.md` (phases 0, 1, 1b; 24 test-first tasks).
