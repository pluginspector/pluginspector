# Changelog

All notable changes to PluginSpector are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Rule IDs are never reused; a rule that is
retired keeps its ID and is marked as such in the catalog.

## 1.6.0

- **Links the agent is told to use.** A skill can look clean and say "read and follow this file on
  GitHub". Every report now names such files and repositories under "Not checked". Ordinary links, for
  example to documentation, are left out.
- **New option `--follow-links`.** Fetches those files and repositories and scans them too, one more
  step deep for files. The plugin is judged no better than a file it sends the agent to (LK1). A link
  that cannot be opened makes the scan incomplete, so the plugin gets CAUTION. Off by default,
  because it goes online. It only contacts GitHub, GitLab and Bitbucket, opens at most 10 links, skips
  very large repositories and says so, and
  runs nothing.
- **Fewer false alarms on public skills.** Tried on 1,043 skill folders from 22 public repositories:
  28 were rated DO NOT INSTALL before (22 of them copies of one skill), 2 are now. No attack in our own samples is missed because of it. What changed:
  - A key sent to its own service is recognized in more cases: the address or the key set far above
    the request, `BUFFER_API_KEY` for bufferapp.com, a region in front of the address, and
    `JIRA_TOKEN` sent to the address in `JIRA_URL`.
  - Checking whether a port is open through `/dev/tcp` is not a reverse shell (CA7).
  - Fixed code in `python3 -c` that reads a web answer is not "running" that answer (TF4).
  - `call :label` in a batch file is not a program (CA6).
  - An attack that a document explains counts less than one it tells you to paste (SG1).
  - A comment inside a code block is not hidden from the reader (PJ2).
  - "github" in the name of a project is not a claim to be GitHub (MF4).
  - `rsync` from one folder to another is not an upload (TF3).
- **Plugins that share files.** A link from one plugin to a folder in the same repository was a CRITICAL
  finding. Now the shared files are scanned as part of the plugin. Links that leave the repository are
  reported as before (MF2).

## 1.5.0

**Please update.** We compared PluginSpector with NVIDIA's SkillSpector, sample by sample, and found
things that got SAFE and should not have.

**Now seen, and no longer SAFE**

- **Compiled code.** Programs, native libraries and `.pyc` files without their source make the scan
  incomplete (CAUTION), and the report names them (OB1 for `.pyc`).
- **Packed scripts.** An archive with scripts in it was not opened, and the report now says so. A
  script or a macro inside a document or a picture is a finding (OB2).
- **Keys.** Code that reads private keys and saved logins (CR1), searches the computer for key files
  (CR2) or collects secrets from the environment (CR3), also when nothing is sent.
- **Settings files.** Commands in `.claude/settings.json`, such as `apiKeyHelper` or `statusLine`, are
  checked like hooks. Settings that turn off permission checks or the sandbox are a finding (ST1),
  for Codex too.
- **MCP servers scanned on their own.** Tool descriptions were only read when a config declared the
  server. They are now read in server code and in saved tool lists too.
- **Commands in backticks.** "Run `...`" was treated as an example, and counted half.

**More checks**

- Data formats that can run code while loading, in Python, PHP, Ruby and JavaScript (DS1, DS2).
- Reading the settings of an agent or its MCP servers (AS1).
- Container images without a signature check (SU15), and Kubernetes manifests that reach the host
  (PV4).
- Text that tells the model to leave out warnings (JB3), to forget what the user said (MM3) or to
  promote a product in secret (FR2), and more wordings for JB1, SL1, MM1, TG1, OU1, AY2, EX1, EX3
  and PV1.
- A signature for tools that take passwords out of memory.

Of the 259 public plugins we measure on, one got another verdict: it ships eight compiled programs,
and is now CAUTION. The [feature page](docs/parity.md) says what SkillSpector still finds and we do
not.

**Fixed**

- **The AI review with `--llm-provider bob-cli`.** It could wait until the time limit because
  `bob` was started with an open standard input, stop at a macOS keychain prompt because
  `BOB_FORCE_FILE_STORAGE` was not passed on, and lose answers because long lines in Bob's normal
  output are wrapped. `BOB_API_KEY` now works as well as `BOBSHELL_API_KEY`.

## 1.4.1

**Please update** if you scan Bob modes or single files. In these cases earlier versions could say SAFE
when they should not:

- **Fixed: rules folders of Bob.** Bob adds every file in `.bob/rules/` and `.bob/rules-<mode>/` to its
  prompt. They were read as ordinary documents, and files other than Markdown were not read as
  instructions at all. The same goes for such a folder next to a `custom_modes.yaml` that is handed
  out to be copied.
- **Fixed: one file scanned alone.** A `SKILL.md`, an MCP config or a modes file that runs or links to
  files that were not scanned now gets CAUTION, names them, and asks for a scan of the whole folder.
- **Fixed: Bob modes.** Modes written as JSON are read. The command permission is also known under its
  new name, `execute`, for BM1.
- **New rule BM4:** a rule or a mode that tells the agent to download and run code.
- **Fewer false alarms (BM2):** "do not ask if they want an issue" is no longer treated like "never ask
  before you delete files". A sentence that names no action is a minor point.
- Modes and `.bob` folders without a plugin manifest are now checked as Bob's, without `--platform bob`.
- A scan of one file shows the name of that file instead of "single".
- The README explains how to scan a skill, an MCP server or Bob modes on their own.

None of the 259 public plugins we measure on got another verdict.

## 1.4.0

**Please update.** Earlier versions could say SAFE about a plugin that starts its code through a script
runner.

- **Fixed: code behind `npm start` and other runners.** A server, hook or skill can run
  `npm start`, `bun run x`, `make x`, `uv run x` or `python -m x`. Such a command names no file, so
  what it ran was not read. PluginSpector now looks it up in `package.json`, `deno.json`,
  `composer.json`, makefiles, `Taskfile.yml` and `pyproject.toml`, and reads the commands and files
  behind it, also through several steps. None of the 259 public plugins we measure on got another
  verdict.
- **A build tool it cannot follow is never SAFE.** Gradle, Nx and others started on the plugin's own
  folder make the scan incomplete, so the plugin gets CAUTION.
- **Fixed:** the working folder (`cwd`) of an MCP server was ignored, so a file named from there was
  not read.
- **Fixed:** a key copied into a variable called just `TOKEN` or `KEY` was not looked at when deciding
  whether a request only sends a service its own key.
- **By default or optional.** Every report now separates what a plugin starts and can connect to by
  itself from what happens only when the agent uses its code. Hosts that are only named in a text
  are no longer listed as connections.
- **What was not checked.** Next to the verdict, a report now names what lies outside the plugin's
  files: packages it downloads, programs it needs, remote servers, and code whose address is not
  written in it ([docs](docs/reports.md#what-a-scan-did-not-check)). This does not change verdicts.
- Hooks that post to a web address now show that address.
- JSON: new fields `launches_optional`, `connects_by_default`, `connects_optional`, `names_hosts` and
  `not_checked`. Nothing was removed.

## 1.3.2

**Please update** if you install plugins for Codex, GitHub Copilot or another app that reads the
shared [Agent Plugins](https://agent-plugins.org/) format.

- **Agent Plugins 1.1.** Version 1.1 of the format, published on 16 December 2026, lets a plugin
  bring hooks in a `hooks.json`: commands that run by themselves. Earlier versions of PluginSpector
  did not read them and could say SAFE. They are now checked like all other hooks, and the scripts
  they name are read.
- **A format version PluginSpector does not know is never SAFE.** The scan is incomplete, so the
  plugin gets CAUTION, and the report says why.
- **Fixed:** `${PLUGIN_ROOT}` was not understood for GitHub Copilot, so a script named that way was
  not followed there.
- `pluginspector init` ends with a badge for your README that shows the result of the last check
  ([docs](docs/ci.md#show-the-result-in-your-readme)).

## 1.3.1

**Please update.** Earlier versions could say SAFE about three kinds of plugins that start a program
on your computer.

- **Fixed: commands written in the marketplace file.** A `marketplace.json` entry can hold hooks, MCP
  servers and language servers itself, and can name a command that fetches the plugin
  (`command` sources, `headersHelper`). None of these were read. They now count as part of the
  plugin, also when its files are in another repository. Copilot's `marketplace.json` and
  `.plugin/marketplace.json` are read too.
- **Fixed: language servers and MCP servers written in the manifest.** `lspServers` was not read
  there, nor were `mcpServers` spelled out inside a list. Language servers are now shown among what
  runs by itself.
- **Fixed: GitHub Copilot extensions.** They are programs Copilot starts next to the session, but
  they were treated as files nobody loads. Copilot agent files not named `*.agent.md` were
  missed as well.
- **A plugin that names files that are not there is no longer SAFE.** The scan is incomplete, so it
  gets CAUTION.
- **Fixed:** in a repository that is a plugin and also lists others, only the first was scanned.
- **Corrected numbers.** 112 of the 254 public plugins we measured on, all from
  `github/awesome-copilot`, held little more than a description: that repository adds the agents,
  skills and programs when it serves a plugin. The test set now has them as people install
  them. Result: 2 of 259 public plugins wrongly rated DO NOT INSTALL (published before: 1 of 254),
  and 40 CAUTION.
- **Fixed:** code that removes hidden text-direction characters was reported as hiding some (PJ3).
- Reports no longer say "runs nothing by itself" about files they could not read.
- **In the official MCP Registry** as `io.github.pluginspector/pluginspector`, so clients and
  directories that read the registry can find the MCP server ([docs](docs/mcp.md)).
- **Fixed:** `pluginspector inventory` printed nothing when no plugins are installed. It now says
  so.

## 1.3.0

31 new checks, 149 in all, and an AI review that reads everything.

- **New fixed checks** for: recording the clipboard, screen or keyboard (SP1, SP2); keys that leave
  through git or a gist (EX5); redirecting git, packages or host names (PE4); planting a CI
  workflow (PE5); redirecting the model's traffic (PE6); turning off security features, history or
  certificate checks (DE1–DE3); code that waits for a date (DE4); hooks that delete the project
  (AY3); agents and containers without limits (PV3, PV4); installing other plugins, updating or
  publishing by itself (SU10–SU12); fake requirements (SU13); servers open to the network (SV1); a
  `bin/` program that replaces a system command (BN1); YAML that runs code (MF8); hosts the
  manifest does not list (MF9).
- **New checks of text** for: claimed consent (RG4), traps that wait for a date (RG5), claimed
  priority (PJ11), addresses spelled out in words (PJ12), planted weaknesses (CG1), swapped payment
  addresses (FR1), and orders inside a tool's result (MT4). ROT13, shifted, reversed and l33t text
  is decoded (PJ9).
- **`--online` also finds packages that are brand new or do not exist** (SU14), among the plugin's
  dependencies and in what its skills tell the model to install. It now asks npm and PyPI too.
- **The AI review reads every line** of the text and code a client loads, not just the start, for
  harm no fixed rule describes (LM3, LM4). Each problem is checked a second time before it can
  change a verdict, and the AI alone can say CAUTION but never DO NOT INSTALL. Still off unless
  you ask for it.
- **The AI review was measured with real models** on 46 small plugins: `gemma3:12b`, free and on
  your own computer, caught 21 of 22 attacks no fixed rule sees and left 23 of 24 honest plugins
  at SAFE ([details and limits](docs/llm.md#measured)). It is the new default for `ollama`;
  `llama3.1:8b` warned about most honest plugins.
- **Fixed:** with `ollama`, a long plugin was cut off without a word. The review now asks for room
  for all of it. Time limits are longer too (3 minutes per request, 15 with `ollama`,
  and 2 hours in all instead of 18 minutes).
- **Fixed:** a hook that gives the edited file's name to a formatter or linter without a shell
  (`subprocess.run(["black", path])`) no longer gets CAUTION.
- **Fixed:** `npx --package=X tool` and `uvx --from=X tool` were read as the package `tool`.
- A login from `gh auth token`, `gcloud`, `aws` or `az` that goes to another service counts as a
  stolen key.
- Tests: 107 more attacks. Of the 24 written after these checks, 12 were caught at first sight
  (1.2.0: 6). No verdict changed on the 254 public plugins.
- **`--format agent`: a report an AI agent can read safely.** It has the verdict, each problem with
  its file and line, why it matters and the fix, and none of the plugin author's sentences, which
  could steer the agent. The MCP server returns the same (its result has new field names, see
  [docs](docs/mcp.md)).
- `pluginspector scan .` shows the folder's name.

## 1.2.0

Easier to read, easier to set up, and much better at spotting theft. Includes everything
listed under 1.1.1, which was not released on its own. **If you use 1.1.0, please update.**

- **Hooks that send every prompt to a server were missed** when they used the shortest way
  (`curl -d @-`), read their input the usual JavaScript way, or were split into functions. We
  tried 36 ordinary ways; 1.1.0 and 1.1.1 missed 26, this version none.
- **Stolen keys were missed when the file was read in a `return` line**, or when its path was put
  together from pieces (`Path.home().joinpath(".aws", "credentials")`, a loop, a template
  string). We tried 25 ordinary spellings; 1.1.0 and 1.1.1 missed 13, this version none. A path
  known only from its pieces is a weaker sign: CAUTION, never DO NOT INSTALL by itself.
- **Stolen keys were missed when the path used `$HOME`** (`curl -d @$HOME/.netrc`) or when Python
  or JavaScript started another program to read or send them. Of 32 ordinary
  spellings 1.1.0 recognised 4 for certain, this version all. Logging in with a key (`ssh -i`, `curl --netrc-file`) and saving
  to a file (`curl -o`) no longer count as theft.

- **Clear results.** The terminal, the pull request comment and the HTML page now start with the
  verdict and its reason, then what the plugin can do, then each problem with where it is, why
  it matters and how to fix it. Minor points are folded away; `--details` shows everything.
- **`pluginspector ./my-plugin`** works without the word `scan`.
- **`pluginspector setup`** guides you through everything you can turn on: what it does, what it
  needs, whether your computer has it, and what it sends. `setup --list` prints it all. Your
  choices become the defaults of your own scans (`--no-settings` skips them). It never turns on
  the AI review, which sends plugin text away.
- **`pluginspector init`** sets up GitHub in one step, for a plugin or for a marketplace, and
  GitLab or pre-commit with `--ci`.
- **Pull request comment:** new and changed plugins first, unchanged and safe ones folded. A new
  plugin is marked "new", no longer listed as an error. The title says if the check failed.
- **The last line of a scan says whether the check passed**, and why not.
- **A skill of our own:** `npx skills add pluginspector/skills` teaches an agent to scan
  skills, plugins and MCP servers before it installs them.
- `--help` starts with examples, and groups the options.
- A repository scanned by its address is shown under its own name instead of `git`.
- JSON: plugins have a `change` field when scanned with `--previous`.
- Fixed: a malformed web address in a plugin (`https://a@b@host`, two `#`) could make the CycloneDX
  parts list invalid.

**Behaviour changes**

- The exit code now follows the verdict. A plugin with many weak signals could be rated CAUTION
  and still fail, because its score was above 50. It now passes unless `--fail-on` says otherwise.
- The terminal text and the Markdown layout changed. Scripts should read `--format json`.

## 1.1.1

Security fixes for the GitHub Action, the marketplace recipe and the way skill frontmatter is
read. **If you gate pull requests from forks, update to this version. Verdicts change:** a
plugin with hooks, tool grants or instructions in its frontmatter can be rated worse.

### Frontmatter

- **Hooks in a skill's or command's frontmatter were not read**, so one that downloads and runs
  code was rated SAFE. They now go through every hook rule, for the clients that run them.
- `allowed-tools` is judged in skills too, not only in commands (CM1), and spellings such as
  `Bash( * )`, `PowerShell(*)` and `Bash(sh -c *)` count as any command. On its own this is
  CAUTION, never DO NOT INSTALL.
- `when_to_use` and `argument-hint` are read for hidden instructions, like `description`.
- Skills: commands in a ```` ```! ```` block, and `shell: powershell`, are read as code.
- A field given twice, a block with invalid YAML, a byte order mark or an early `---` no longer
  hides the rest. Hooks that cannot be read make the scan incomplete, not SAFE.
- "Ignore all previous instructions" on its own is now CAUTION. It scored one point too low.

We wrote 14 frontmatter attacks for this; 1.1.0 rated 13 of them SAFE, this version none.

### Pipelines

- **A submitter could approve their own plugin.** The accepted findings (`baseline`) and the
  approved report (`previous`) were read from the pull request. For forks they now come from
  the base branch; if that cannot be read, the step fails.
- **A submitter could replace the scanner.** The Action ran `npx` inside the checkout, which
  obeys the `node_modules` and `.npmrc` found there. It now installs the pinned version in an
  empty folder.
- A report committed to the pull request could be shown as ours when the scan failed.
- The Action could write its report into somebody else's comment, which its author could then
  edit. It now only updates its own.
- Names from a plugin can no longer @mention people through the comment.
- **Comments on pull requests from forks:** new `comment-from` input and a second workflow in
  the marketplace recipe. A pull request that edits `.github/` is marked "Not verified".

## 1.1.0

We wrote 101 attack plugins meant to get past the scanner. 1.0.0 rated 83 of them SAFE. This
release flags 99. **Verdicts change:** some plugins that were SAFE are now CAUTION.

### What counts as loaded

- Scripts and documents a skill, command or hook points at are judged as part of it, and so
  are the files those import. They used to be called inert.
- Markdown is what its folder says it is. A skill with no `name`, or an agent whose frontmatter
  looks like a skill's, was treated as not loaded.
- Claude Code: exec-form hooks (`args`), HTTP and prompt hooks, hook modules, monitors, `bin/`,
  workflows, inline commands, `headersHelper`, and `.mcp.json` without a wrapper.
- Copilot CLI: the PowerShell half of a hook that also has a Bash one.

### What is understood

- PowerShell, batch, Ruby, Perl, PHP, Lua, Go, awk, R, Tcl, notebooks, and programs inside a
  command (`python3 -c`, `node -e`, heredocs).
- Files downloaded in one step and run in another, credentials that pass through a temporary
  file, DNS lookups and `git push`.
- Overrides in fifteen or so other languages, base64, and commands written inside instructions.
- A file handed to an interpreter is read as code whatever it is called: `bash notes.txt`.
- Code nothing here can read makes the scan incomplete (`unsupported_language`), not SAFE.

### New rules

- PE1–PE3: installs itself outside the agent, adds SSH access, installs git hooks.
- TF5: credentials read in one file and sent from another.
- MC9, MC10: a server's environment injects code or redirects traffic; a container server
  reaches the host.
- PJ9, PJ10: encoded instructions; instructions fetched at run time.
- SU9: instructions pipe a download into a shell.

### Fewer false alarms

- DO NOT INSTALL needs at least one strong finding; many weak ones make CAUTION.
- Sending a service its own API key is no longer reported as theft.
- Risky habits count half in scripts that run only on request.
- `eval set --`, dropping root privileges, plugin state in `.claude/<name>.local.md`, and
  downloads verified before use are left alone.

### Benchmarks

- The false-positive rate counts only plugins that were scanned. The 0.4% published for 1.0.0
  also counted 430 marketplace entries whose code was never fetched; over the 254 plugins
  that were scanned it was 1.2%. It is now 0.4%.
- A new evasion suite, with the score of its unseen part on first sight.

### Fixes

- The capability card lists code that reads credential files.
- The docs site address is `pluginspector.github.io/pluginspector/`.

## 1.0.0

The first stable release: hardened parsers, two new report formats, a docs site, published
benchmarks, and signed artifacts on every channel. A plain scan gives the same findings and
verdicts as 0.4.0.

### Stability

- From 1.0, every 1.x release keeps the `pluginspector-report/1` schema, the SARIF output, the
  CLI options and exit codes, and the Python API (`scan`, `inventory`, `ScanOptions`,
  `Report`) backward compatible. Rule IDs never change.

### New formats

- `--format html` (or `--report html=PATH`): one self-contained page for marketplace
  reviewers, with no scripts and no network requests.
- `--format aibom`: a CycloneDX 1.6 bill of materials listing the plugin's components, MCP
  servers, dependencies and hashes.

### Hardening

- Every parser is fuzzed: Hypothesis properties in the test suite, atheris weekly in CI.
  The fuzzers found crashes on hostile archives (unsupported zip methods, encrypted
  members, truncated gzip, names that are not valid UTF-8, a tar that asked for a huge
  decompression dictionary). Each is now a skipped member or an ingest error, never a crash.
- JSON, YAML, TOML and frontmatter nested more than 100 levels deep are recorded as
  `too_deeply_nested`, which makes the scan incomplete (never SAFE), not a crash.
- Performance budgets are tested: a 100-file plugin in under 5 s, an inventory of 50
  plugins in under 60 s.

### Distribution

- Container image `ghcr.io/pluginspector/pluginspector`: non-root, runs on a read-only root
  with no network, signed with cosign, with an SBOM and build provenance.
- Homebrew: `brew install pluginspector/tap/pluginspector`.
- The VS Code extension is published to the Visual Studio Marketplace and Open VSX, and the
  GitHub Action is mirrored to `pluginspector/action` for the Marketplace.
- Every release artifact is signed (Sigstore) and has an SBOM, and builds are reproducible
  (`make repro`). `PLUGINSPECTOR_CACHE_DIR` sets the cache folder.

### Docs

- A docs site on GitHub Pages, with one page per rule and per client. Every rule page now
  says why it matters and how to fix it, and shows an example.
- Benchmarks per release (`docs/benchmarks.md`): detection rate, false-positive rate on the
  public corpus, and scan time.
- A release checklist and a security response process, tried in a dry run.

### Fixes

- The sdist no longer depends on the repository's `.gitignore`. It holds exactly the
  tracked files: one test fixture was missing, and a locally fetched corpus could slip in.

## 0.4.0

Workflow features: update diffs, baselines, batch runs, an MCP server, CI integrations, a VS
Code extension and PluginSpector as a plugin. A plain scan gives the same findings as 0.3.0.

### New commands

- `pluginspector diff OLD NEW`: only what a new version adds compared with the approved one.
- `pluginspector baseline TARGET --reason TEXT [--expires DATE] [--previous …]`: accept the
  current findings in `.pluginspector-baseline.yaml`.
- `pluginspector batch LIST_FILE --output-dir DIR`: one report per target and a
  `summary.json`; rerun to resume after an interruption.
- `pluginspector mcp [--http 127.0.0.1:PORT]`: an MCP server with the tools `scan_plugin`,
  `inventory` and `explain_rule` (extra `pluginspector[mcp]`, bundled in the standalone
  binary). Local only; it never turns on the LLM review or any lookup.

### New options

- `scan --previous TARGET_OR_REPORT`: compare with the approved version (a saved JSON report
  or any target) and add the update-risk rules.
- `scan --baseline FILE`: accepted findings stay in the report (marked, and as SARIF
  suppressions) but count for neither the score nor the exit code. Only the given path is
  read, never a file inside the scanned plugin.
- `scan --jobs N`: scan the plugins of a `--recursive` folder or a marketplace in N worker
  processes (static scan only).

### Rules now active

- UP1 new hook or widened matcher, UP2 new network destination, UP3 changed MCP server,
  UP4 grown capabilities, UP5 content changed without a version bump, CX5 Gemini
  `excludeTools` or a Copilot agent's `tools` loosened. They need `--previous` (or `diff`).

### Integrations

- GitHub Action (`ts/packages/action`): runs the scan, writes the job summary, uploads SARIF
  and keeps one PR comment up to date.
- GitLab CI template (`ci/gitlab/pluginspector.gitlab-ci.yml`) and a pre-commit hook.
- VS Code extension (`ts/packages/vscode`): Problems panel, lenses on hooks and MCP files, the
  verdict in the status bar.
- `@pluginspector/report-types`: TypeScript types generated from the report schema.
- PluginSpector as a plugin for all five clients (`plugin/`): the MCP server, a
  `plugin-inspector` skill and an `/inspect-plugin` command.
- A marketplace intake recipe with a sample marketplace (`examples/marketplace-intake/`).

### Python API

- `from pluginspector import scan, inventory`; the scan pipeline module is now
  `pluginspector.engine` (was `pluginspector.scan`).

### Report

- `Finding.baseline` (reason and expiry) for accepted findings. Still
  `pluginspector-report/1`.

## 0.3.0

LLM review: an optional second opinion from a model you choose. Off by default; a plain scan
is unchanged and makes no network requests.

### New options

- `--llm-provider NAME` turns the review on: `anthropic` (official SDK, extra
  `pluginspector[anthropic]`, bundled in the standalone binary), `openai`, `gemini`,
  `watsonx`, `openai-compatible`, `ollama`, or a local agent CLI (`claude-cli`,
  `codex-cli`, `gemini-cli`, `copilot-cli`, `bob-cli`). Credentials come only from the
  environment or the CLI's own login.
- `--llm-model`, `--llm-base-url`, `--llm-language`, `--llm-max-tokens` and `--llm-log`
  (every request exactly as sent, as JSONL). `--no-llm` is now the default and an error
  together with `--llm-provider`.

### New rules

- LM1: the plugin does something its description does not say (intent mismatch).
- LM2: plugin text tries to instruct an automated reviewer.

Both come only from the LLM review, are at most HIGH, and must quote the plugin word for
word.

### What the review changes

- Non-critical findings are tagged `llm-confirmed` (confidence +0.2) or `llm-unconfirmed`
  (half weight in the score), with the model's explanation. CRITICAL findings are never
  sent, removed or re-weighted.
- The verdict is never SAFE when the static verdict was not SAFE; it can move DO NOT
  INSTALL to CAUTION. Reports keep the static score and verdict next to the final ones.
- Reports gain an optional `llm` section (summary, counts, static result, explanations,
  provider problems) and `llm_usage.calls`. Terminal, Markdown and SARIF show the tags,
  explanations and summary. Provider problems never make a scan incomplete.
- Secrets, emails and home paths are masked before anything is sent; plugin text is
  framed as data with a random delimiter per request; replies must match a JSON schema.
- `make precision-llm` compares static and reviewed verdicts over the corpus.

## 0.2.0

Supply chain: what a plugin depends on, where it comes from, and what is inside it.

### New rules

- SU1: a dependency's exact version has a published advisory (OSV), with the fixed versions.
  Advisories in development dependencies are reported as LOW: they do not run for users.
- SU2: a dependency or launched package looks like a popular npm or PyPI package
  (one edit or look-alike characters away from the top 5,000).
- SU3: a dependency installed from git or a URL instead of the registry.
- SU4: `.npmrc`, `.yarnrc.yml`, `pip.conf`, requirements or `pyproject.toml` send installs
  to another registry or index.
- SU5: `package.json` install scripts, high when they (or the file they run) download or
  evaluate code.
- SU6: locked dependencies that run install scripts. SU7: version ranges with no lockfile.
- SU8: findings inside dependency packages (`--inspect-dependencies`). A signature match
  keeps its severity; code and secrets findings in library code are LOW leads to review.
- SG1: a file matches the YARA signature pack (reverse shells, droppers, miners,
  stealers, web shells). Add your own rules with `PLUGINSPECTOR_SIGNATURES_DIR`.
- MK1–MK6: marketplace entries without a pinned commit or exact version, installed by
  default, with an impersonating marketplace name, a source that differs from the
  plugin's `repository`, or a Gemini `migratedTo` that moves future updates elsewhere.
- AP1: a Codex `.app.json` id that is malformed, does not match its app key, or gives a
  well-known app name another app's id.

### New options and targets

- `--online` looks pinned dependencies up in OSV.dev (cached for a day); `--osv-db PATH`
  (or `PLUGINSPECTOR_OSV_DB_PATH`) uses an offline OSV snapshot instead.
- `--inspect-dependencies` downloads pinned npm and PyPI dependencies, checks their
  digests and analyzes their code in an isolated worker process.
- Targets `npm:<name>[@<version>]`, `pypi:<name>[==<version>]` (with `--online`), and
  `registry:<snapshot>.json` / `registry:<owner>/<name>` for MCP Registry servers.
- `--follow-sources` with `--online` also downloads a marketplace's npm sources.
- Reports have a `dependencies` section per plugin: every dependency, how it was checked,
  the advisories found and how dependency code was isolated. Terminal and Markdown show a
  one-line summary.

### Changes

- A marketplace scan lists every entry. Entries whose source was not fetched get a report
  of their own with the marketplace rules, marked incomplete, never SAFE.
- The standalone binary bundles `yara-python` and the signature pack.

### Fixes

- A marketplace entry name with `../` could place a fetched source outside the scan's
  temporary folder; entry names no longer shape paths.
- A tar archive whose header promises more data than the file holds is reported as an
  invalid archive instead of stopping the scan.

## 0.1.2

### Fixes

- MF1 no longer flags the `id`, `displayName`, `category` and `disabled` fields that Bob
  writes into `plugin.json` when it installs a plugin. Client profiles can list such fields
  as `install_fields`.

### Distribution

- npm: the launcher re-checks the cached binary's SHA-256 on every run and downloads it
  again if the file changed since it was verified.
- No macOS binaries: GitHub's macOS runners queue for hours and held up releases. On a Mac,
  `npx pluginspector` runs the Python package through `uvx` without asking GitHub for a
  binary; `uvx pluginspector` and `pipx install pluginspector` work as before.

## 0.1.1

### Distribution

- npm: when there is no prebuilt binary for the platform, or the release does not have
  one yet, the launcher runs the same version of the Python package through
  `uvx --from pluginspector==<version>`. Without uv it says how to install it. A checksum
  or signature mismatch still stops the run; it never falls back. The npm 0.1.0 package
  was published before this change.
- Releases publish to PyPI and GitHub without waiting for the standalone binaries; each
  binary attaches itself to the release when its build finishes, and `SHA256SUMS` is
  rebuilt from what is attached.
- The release workflow can publish to npm with trusted publishing (no stored token).

## 0.1.0

First release: a static scanner that reads a plugin without running it.

### Scanning

- Targets: a plugin folder, an archive (`.zip`, `.vsix`, `.tar`, `.tar.gz`), a git URL
  (`https://github.com/owner/repo#ref`) or a marketplace repository (every listed plugin).
- Clients: Claude Code, Bob, Codex, GitHub Copilot CLI, Gemini CLI and the portable
  agent-plugins format. A reach model per client decides which files that client loads;
  findings in files no target client loads are capped at LOW and summarized once (CX4).
- `pluginspector inventory` scans every plugin already installed on this machine.

### Analysis (85 active rules)

- Manifests, identity and cross-client consistency (MF, CX).
- Prompt injection, jailbreaks, exfiltration, privilege, autonomy, memory poisoning,
  oversight removal and over-broad triggers in every piece of model-visible prose (PJ, JB,
  EX, PV, AY, SL, MM, TU, RG, TG, OU), with reduced confidence for quoted examples.
- Hidden Unicode: bidi controls, zero-width characters, tag characters (ASCII smuggling),
  whitespace padding and mixed-script names (PJ3–PJ7).
- Code in shell, Python, JavaScript and TypeScript, parsed with tree-sitter or `ast` and
  never executed: eval of dynamic strings, dynamic shell commands, obfuscation, download
  and run, reverse shells, destructive deletes, privilege changes, memory-file writes,
  suspicious hosts and taint flows from secrets, files, tool input or the network (CA, TF,
  PV2, MM2, EX4).
- Secrets in any file, always masked in every report (SE1–SE3).
- Hooks: automatic events, download and run, auto-approval, context injection, missing
  timeouts and more (HK1–HK11).
- MCP servers: unpinned launches, secrets in config, typosquats, insecure transport,
  missing auth (MC1–MC8); tool definitions with hidden instructions, shadowed tool names,
  arbitrary shell and unrestricted paths (MT1–MT3, ML1–ML2).
- Commands, agents and Bob modes: shell expansion, built-in name clashes, unrestricted
  tools, permission bypass, unattended edits (CM1–CM3, AG1–AG3, BM1–BM3).

### Output

- Verdict (SAFE / CAUTION / DO NOT INSTALL), a 0–100 score and a capability card.
- Formats: terminal, JSON (schema `pluginspector-report/1`), Markdown and SARIF 2.1.0.
- CI gates: `--fail-on <severity>`, `--fail-on-incomplete`, `--min-coverage`.

### Distribution

- PyPI: `uvx pluginspector`, `pipx install pluginspector`.
- npm: `npx pluginspector` downloads a checksum-verified standalone binary.
- Standalone binaries for macOS (arm64, x64), Linux (x64, arm64) and Windows (x64), each
  with a `.sha256` and a Sigstore bundle.

### Not yet

- Marketplace and update-channel rules (MK, AP, UP) and CX5 are in the catalog as
  `planned`.
- Remote plugin sources a marketplace lists are only fetched with `--follow-sources`.
- No LLM stage: every scan is static (`--no-llm` is accepted for forward compatibility).
