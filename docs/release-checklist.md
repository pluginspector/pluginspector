# Release checklist

The steps for 1.0.0 and every release after it, in order. The one-time setup of each
channel (environments, tokens, the tap, the marketplace publishers) is in
[RELEASING.md](../RELEASING.md); do that first.

## Before tagging

1. `main` is green in CI, including the `reproducible` and `docs` jobs.
2. Bump the version and the pins, and add the changelog section (RELEASING.md, "Every release").
3. Run, from a clean checkout of `main`:

   ```sh
   make test lint docs-check ts-test
   make repro        # "reproducible: 3 artifacts identical"
   make site         # the docs site builds with --strict
   make corpus && make benchmark   # regenerates docs/benchmarks.md for this version
   ```

4. Commit the regenerated `docs/benchmarks.md` if it changed.

## Tag

```sh
git tag -s v1.3.1 -m "PluginSpector 1.3.1"
git push origin main v1.3.1
```

The tag starts `release.yml` (every channel), which starts `pages.yml` (the docs site).

## Approve each environment

The workflow waits for a reviewer on each: `pypi`, `npm`, `ghcr`, `homebrew`, `vscode`,
`open-vsx`, `action` and `github-pages`. A channel whose token is not set logs a notice and
succeeds without publishing.

## Verify each channel

| Channel | Check |
|---|---|
| PyPI | `uvx pluginspector@1.3.1 --version` |
| npm | `npx pluginspector@1.3.1 --version` (downloads and verifies the binary) |
| MCP Registry | <https://registry.modelcontextprotocol.io/v0.1/servers?search=pluginspector> shows 1.3.1 |
| GHCR | `docker run --rm ghcr.io/pluginspector/pluginspector:1.3.1 --version`, then `cosign verify ghcr.io/pluginspector/pluginspector:1.3.1 --certificate-identity-regexp '^https://github.com/pluginspector/pluginspector/' --certificate-oidc-issuer https://token.actions.githubusercontent.com` |
| Homebrew (once the tap exists) | `brew install pluginspector/tap/pluginspector && pluginspector --version` |
| GitHub Marketplace | <https://github.com/marketplace/actions/pluginspector> shows 1.3.1 |
| VS Code Marketplace | `code --install-extension pluginspector.pluginspector-vscode` |
| Open VSX | <https://open-vsx.org/extension/pluginspector/pluginspector-vscode> shows 1.3.1 |
| [Agent skill](https://github.com/pluginspector/skills) | Change the version in its `SKILL.md`; its own check scans it with that version |

## Verify the signatures

One artifact of each kind, after downloading it from the release:

```sh
gh attestation verify pluginspector-1.3.1-linux-x64 --repo pluginspector/pluginspector
gh attestation verify pluginspector-1.3.1-py3-none-any.whl --repo pluginspector/pluginspector
gh attestation verify pluginspector-1.3.1.cdx.json --repo pluginspector/pluginspector
gh attestation verify pluginspector-npm-cli-1.3.1.cdx.json --repo pluginspector/pluginspector
gh attestation verify pluginspector-vscode-1.3.1.vsix --repo pluginspector/pluginspector
gh attestation verify oci://ghcr.io/pluginspector/pluginspector:1.3.1 --repo pluginspector/pluginspector
sha256sum -c SHA256SUMS --ignore-missing
```

## Docs site

<https://pluginspector.github.io/pluginspector/> shows the new version's pages (the rule pages and
`benchmarks.md` come from the tag).

## Announce

- The GitHub release notes are the changelog section; add a short summary at the top.
- Post in GitHub Discussions (Announcements), linking the release and the benchmarks.

## What 1.x promises

Every 1.x release keeps these backward compatible:

- the `pluginspector-report/1` JSON schema (fields are only added);
- the SARIF output;
- the CLI options and exit codes;
- the Python API: `scan`, `inventory`, `ScanOptions`, `Report`.

Rule IDs never change: a retired rule keeps its ID. A change that breaks any of these
waits for 2.0.
