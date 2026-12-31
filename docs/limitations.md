# Limits and threat model

## What PluginSpector does

It reads a plugin the way a careful reviewer would, without running anything:

- works out what each client you name would load, start and show to the model;
- follows a hook's input and stolen keys through the functions of a file, not across files;
- parses shell, Python, JavaScript and TypeScript and follows data from secrets, files,
  tool input and the network into shells, `eval` and network calls;
- reads the frontmatter of skills, commands and agents: the hooks it declares, the tools it
  grants, and the text a client shows its model (`description`, `when_to_use`);
- reads every piece of text the model will see (skills, commands, agents, modes, rules,
  tool descriptions) for injected instructions, hidden characters and over-broad triggers;
- checks hooks, MCP server configs and tool definitions, manifests and marketplace
  metadata for the specific ways each of them is abused.

## What a SAFE verdict does not mean

- **It is not a proof.** A static scan sees what is written. Code that downloads its real
  payload later, decides what to do from a server response, or hides behind layers of
  indirection the analyzers do not follow can look clean. Download-and-run and
  network-to-shell patterns are flagged precisely because the scanner cannot see past them.
- **Some languages are read more closely than others.** Shell, Python, JavaScript and
  TypeScript are parsed. PowerShell, batch, Ruby, Perl, PHP, Lua, Go, awk, R and Tcl are read
  line by line, which finds plain theft and downloads but not logic spread over functions.
  Code in any other language that runs by itself makes the scan incomplete (CAUTION).
- **New tricks get through.** Of 63 attacks written after the checks they were tried on, 36 were
  flagged on first sight ([benchmarks](benchmarks.md)). Most of those misses are fixed; the
  next attacker will have others. Still missed today: harmful orders in plain, official-sounding
  sentences, or split over several files. Only the AI review reads for meaning. A skill that pipes an installer into a shell is reported (SU9) but does not change the
  verdict on its own, because many honest skills do it.
- **Runners it does not know.** Code behind npm, pnpm, yarn, bun, deno, make, just, Task, composer, uv,
  `python -m` and a few more is looked up and read. A build tool outside that list, such as Gradle
  or Nx, that is started on the plugin's own folder makes the scan incomplete (CAUTION).
- **Only what is in front of it.** Scan the plugin as it is served. Some repositories keep a
  plugin's skills and programs elsewhere and add them on publishing. If its manifest names files
  that are not there, the scan is incomplete (CAUTION). A folder scanned on its own also
  leaves out what its marketplace entry adds, so scan the repository with the `marketplace.json`.
- **Formats change.** PluginSpector knows Agent Plugins 1.0 and 1.1. A plugin that says it uses a
  newer version makes the scan incomplete (CAUTION), because it may start things in ways nobody
  here has looked for. Update PluginSpector and scan again.
- **Packaged MCP servers are not opened.** A `.mcpb` or `.dxt` bundle makes the scan
  incomplete.
- **Remote content is not scanned by default.** Packages an MCP server launches
  (`npx some-server`, `uvx tool`, a container image) and the plugin's dependencies are
  read from its manifests and lockfiles, not fetched. `--inspect-dependencies` downloads
  pinned npm and PyPI dependencies and analyzes their code; container images and git
  dependencies are never fetched. Unpinned launches are flagged so you know where trust
  is being extended.
- **Links are named, not opened.** A skill can say "read this file on GitHub". The report names such
  files and repositories; `--follow-links` fetches and scans them. Only links on GitHub, GitLab and
  Bitbucket are recognized. A linked repository without plugins, skills or MCP settings is an ordinary
  software project: it is named and not judged, even when the skill says to run something from it.
- **Security skills look like attacks.** A skill that teaches how to find injections is full of them.
  Quoted and explained examples count less, but a skill with many can still be rated DO NOT INSTALL.
- **Known vulnerabilities need a source.** Without `--online` or `--osv-db`, dependencies
  are listed in the report but not checked against OSV, and the report says so. Only
  exact versions (from a lockfile or a pinned launch) can be checked.
- **Signatures find known tooling.** The YARA pack (SG1) recognises common reverse
  shells, droppers, miners, stealers and web shells. Custom or obfuscated malware will
  not match; the code rules and the capability card are the backstop.
- **Updates change things.** A scan covers one version. Pin what you install and scan
  again when it changes; `--previous` (or `pluginspector diff`) compares the new version with
  the one you approved, but only against what that earlier scan saw.
- **A baseline is a promise you make.** Accepted findings, CRITICAL ones included, stop
  counting until their entry expires or the evidence changes. Keep baselines in the
  repository that runs the gate, review changes to them like code, and set expiry dates.
- **Prose detection is pattern-based.** It catches the common and the known; a novel
  phrasing of an injection can get through. The optional [LLM review](llm.md) reads all
  text and code for harm no pattern describes (LM3, LM4), for text aimed at reviewers (LM2) and
  for behaviour the description does not mention (LM1), but it is off by default.
- **The LLM review is an adviser, not a judge.** It reads text the plugin author wrote and
  can be misled, so it can only add HIGH findings and soften non-critical ones; it never
  clears a CRITICAL and never makes a non-SAFE plugin SAFE. Its answers vary between
  models and runs, so a reviewed report is not reproducible the way a static one is. It
  sends redacted plugin text to the provider you chose; use `ollama` to keep it local.

## False positives

Some rules flag capabilities, not misbehaviour: a hook that runs on every session start,
an MCP server without an auth header, an agent with every tool. These are LOW or MEDIUM
or carry reduced confidence, and they exist so you know what you are installing.
Security guides that quote attacks to warn about them get reduced confidence too.

When a finding is right about your plugin but acceptable, accept it with a reason in a
baseline (`pluginspector baseline`) instead of lowering the gate.

If a finding is wrong, please
[report it](https://github.com/pluginspector/pluginspector/issues/new?template=false_positive.yml)
with a minimal plugin that reproduces it. Rules are tuned against a corpus of public
plugins; the maintainers track how often each rule fires there.

## How the scanner protects you

Scanning a hostile plugin must not hurt the machine doing the scan:

- Nothing in the target is executed, imported or `eval`ed, and no package manager is run.
  The only external programs are `git`, to clone a URL target, run with hooks and
  credential prompts disabled, and PluginSpector's own inspect worker.
- A scan opens no network connection unless you ask: `--online` (OSV.dev, npm, PyPI, the
  MCP Registry), `--inspect-dependencies`, a git URL target, `--follow-sources` or
  `--follow-links` (GitHub, GitLab and Bitbucket). Online requests go over HTTPS to a fixed list of hosts and send package names and versions
  only.
- `--inspect-dependencies` unpacks dependency archives in a separate worker process that
  cannot open sockets or start programs (an audit hook in Python). On Linux it also gets
  its own network namespace when the kernel allows unprivileged ones; on macOS it runs
  under `sandbox-exec`. On Windows, and on Linux systems that forbid namespaces, only the
  audit hook applies; the report says so (`isolation_reduced`).
- Archives are extracted with limits on size, file count, depth and compression ratio;
  members with absolute paths, `..` or links out of the tree are skipped.
- Every parser has a size limit and a time or depth limit; a file that hits one is
  recorded as not analyzed, not crashed on.
- Text from the plugin is cleaned of terminal escape sequences and hidden characters
  before it reaches your terminal or a Markdown report; secrets are masked in every
  format.

Found a way around any of these? See [SECURITY.md](../SECURITY.md).
