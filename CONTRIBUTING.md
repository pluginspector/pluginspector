# Contributing to PluginSpector

Thank you for helping. PluginSpector is an independent community project; contributions
of every size are welcome, from a false-positive report to a new client.

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Ways to help

- **Report a false positive or a missed detection** with the issue templates. A minimal
  plugin that reproduces it is the most useful thing you can send.
- **Propose or write a rule**: see [Writing a rule](docs/writing-rules.md).
- **Add or update a client**: clients change their plugin formats; see
  [Adding a client](docs/adding-a-client.md).
- **Improve the docs**: anything that confused you will confuse the next person.

Security problems in PluginSpector itself (a plugin that makes the scanner run code,
escape the scanned tree, hang or print escape sequences) go through private reporting:
see [SECURITY.md](SECURITY.md). So does live malware you found with it.

## Development setup

You need [uv](https://docs.astral.sh/uv/) (it installs Python 3.12 if needed) and, for the
npm launcher only, Node 18+.

```sh
# Fork pluginspector/pluginspector on GitHub first, then:
git clone https://github.com/<you>/pluginspector.git
cd pluginspector
git remote add upstream https://github.com/pluginspector/pluginspector.git
cd python
uv sync
uv run pytest
```

From the repository root:

| Command | What it does |
|---|---|
| `make test` | Python test suite (fast; no network). |
| `make lint` | `ruff check`, `ruff format --check`, `mypy --strict`. |
| `make perf` | Wall-clock performance budgets (100-file plugin < 5 s, inventory of 50 < 60 s). |
| `make fuzz` | Long Hypothesis run over every parser (atheris runs weekly in CI). |
| `make docs` | Regenerate `docs/clients/` and `docs/rules/` from `shared/` (rule examples come from each rule's positive fixture). |
| `make docs-check` | Fail if the generated docs are stale. |
| `make site` | Build the documentation site into `build/site/` (strict). Preview it with `uv run --project python --group docs mkdocs serve`. The site is published to GitHub Pages from release tags. |
| `make schema` | Regenerate the JSON report schema after changing `models.py`. |
| `make corpus` | Fetch the public plugin corpus (pinned commits) into `python/tests/corpus/.cache/`. |
| `make corpus-test` | Scan the whole corpus: build checks, false-positive budget, Bob ⊇ Claude. |
| `make benchmark` | Detection rate, false-positive rate (needs `make corpus`) and scan time, into `docs/benchmarks.md` and `build/benchmarks.json`. |
| `make precision` | Per-rule hit statistics over the corpus, in `build/precision.json`. |
| `make ts-test` | Build and test the npm launcher in `ts/`. |
| `make image` | Build the container image as `pluginspector:dev` (`CONTAINER=podman` to use Podman). `uv run pytest -m container` runs it read-only with no network. |
| `make binary` | Build a standalone binary for this machine with PyInstaller (`dist/`). |

Regenerate golden reports after an intended output change:

```sh
cd python && PLUGINSPECTOR_UPDATE_GOLDEN=1 uv run pytest tests/e2e tests/report -k golden
```

## Workflow

1. Open an issue first for anything larger than a small fix, so we can agree on the
   approach.
2. Work on a branch in **your fork** (`git switch -c my-change upstream/main`). The main
   repository accepts changes only as pull requests from forks; `main` is protected and
   needs every CI check to pass. Keep a pull request to one change.
3. Write the test first: a fixture or unit test that fails without your change.
4. Run `make test lint docs-check` (and `make ts-test` if you touched `ts/`).
5. Open the pull request from your fork and fill in the template. A maintainer approves
   the CI run for outside contributions, then CI runs the same checks on Linux and
   Windows.

Commits: short imperative subject ("Add HK12 for …", "Fix MC1 on pinned uvx"), a body
that says why. Sign off is not required.

## Ground rules

These keep the scanner safe to point at hostile plugins. Reviews hold every change to
them.

- **Never execute scanned content.** Code is parsed (`ast`, tree-sitter), never imported,
  run or `eval`ed. The only subprocess is `git`, in `ingest/git.py`, with its hardened
  configuration.
- **Every parser has a limit.** Size, depth and time caps; a file that hits one becomes a
  completeness issue, never a crash or a hang.
- **Untrusted text is cleaned** with `report.sanitize.clean` (terminal) or `clean_md`
  (Markdown) before it is shown.
- **Secrets are masked** in every report format. Evidence goes through `make_finding`
  and the redaction step; do not build report text around them.
- **Defanged test data only.** Hosts use `.invalid` (or `127.0.0.1`), payloads do not
  work, no real secrets; key-shaped strings and hidden characters are generated at test
  time.
- **Rule IDs are never reused.**
- **Runtime dependencies are fixed**: click, pydantic, PyYAML, jsonschema, rich and the
  tree-sitter packages. Adding one needs a discussion in an issue first. The npm launcher
  has no runtime dependencies.

## Code style

- Python 3.12, typed throughout; `mypy --strict` must pass.
- `ruff` for lint and formatting (line length 100).
- Small modules with one job; follow the layout in [Architecture](docs/architecture.md).
- Comments say why, not what.
- TypeScript in `ts/`: strict mode, Node built-ins only.

## Releases

Maintainers release from tags; see [RELEASING.md](RELEASING.md).

## License

PluginSpector is licensed under Apache-2.0. By contributing you agree that your
contribution is licensed under the same terms.
