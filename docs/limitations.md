# Limits and threat model

## What PluginSpector does

It reads a plugin the way a careful reviewer would, without running anything:

- works out what each client you name would load, start and show to the model;
- parses shell, Python, JavaScript and TypeScript and follows data from secrets, files,
  tool input and the network into shells, `eval` and network calls;
- reads every piece of text the model will see (skills, commands, agents, modes, rules,
  tool descriptions) for injected instructions, hidden characters and over-broad triggers;
- checks hooks, MCP server configs and tool definitions, manifests and marketplace
  metadata for the specific ways each of them is abused.

## What a SAFE verdict does not mean

- **It is not a proof.** A static scan sees what is written. Code that downloads its real
  payload later, decides what to do from a server response, or hides behind layers of
  indirection the analyzers do not follow can look clean. Download-and-run and
  network-to-shell patterns are flagged precisely because the scanner cannot see past them.
- **Remote content is not scanned.** Packages an MCP server launches (`npx some-server`,
  `uvx tool`, a container image) are not fetched. Unpinned launches are flagged so you
  know where trust is being extended.
- **Updates change things.** A scan covers one version. Pin what you install and scan
  again when it changes.
- **Prose detection is pattern-based.** It catches the common and the known; a novel
  phrasing of an injection can get through. There is no LLM stage yet.

## False positives

Some rules flag capabilities, not misbehaviour: a hook that runs on every session start,
an MCP server without an auth header, an agent with every tool. These are LOW or MEDIUM
or carry reduced confidence, and they exist so you know what you are installing.
Security guides that quote attacks to warn about them get reduced confidence too.

If a finding is wrong, please
[report it](https://github.com/pluginspector/pluginspector/issues/new?template=false_positive.yml)
with a minimal plugin that reproduces it. Rules are tuned against a corpus of public
plugins; the maintainers track how often each rule fires there.

## How the scanner protects you

Scanning a hostile plugin must not hurt the machine doing the scan:

- Nothing in the target is executed, imported or `eval`ed. The only external program is
  `git`, to clone a URL target, run with hooks and credential prompts disabled.
- Archives are extracted with limits on size, file count, depth and compression ratio;
  members with absolute paths, `..` or links out of the tree are skipped.
- Every parser has a size limit and a time or depth limit; a file that hits one is
  recorded as not analyzed, not crashed on.
- Text from the plugin is cleaned of terminal escape sequences and hidden characters
  before it reaches your terminal or a Markdown report; secrets are masked in every
  format.

Found a way around any of these? See [SECURITY.md](../SECURITY.md).
