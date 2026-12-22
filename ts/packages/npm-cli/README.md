# pluginspector (npm)

Security scanner for AI agent plugins: Claude Code, Bob, Codex, GitHub Copilot CLI,
Gemini CLI and the portable agent-plugins format. It reads a plugin without running it
and tells you what the plugin can do on your machine and whether it is safe to install.

```sh
npx pluginspector scan ./my-plugin
npx pluginspector scan https://github.com/owner/repo --format markdown
```

This package is a small launcher with no runtime dependencies. On first run it downloads
the standalone PluginSpector binary for your platform from the matching GitHub release,
checks its SHA-256 against the published `.sha256` file, caches it in
`~/.cache/pluginspector/<version>/` (or `$XDG_CACHE_HOME/pluginspector/<version>/`) and runs
it with your arguments. The binary's exit code is passed through. On later runs it hashes
the cached binary again and downloads it afresh if it no longer matches.

Prebuilt binaries: Linux (x64, arm64), Windows (x64). On macOS, or if there is no
binary for your platform, or the release does not have it yet, the launcher runs the same
version of the Python package with [uv](https://docs.astral.sh/uv/) instead
(`uvx --from pluginspector==<version> pluginspector …`). Without uv it tells you how to
install it, or to use `pipx install pluginspector`. A checksum or signature failure is
never a reason to fall back: it stops with an error.

## Signature check

Every release binary is signed with Sigstore. If the optional `sigstore` package is
installed next to this one (`npm i -g sigstore`), the launcher also verifies the signature
against the release workflow's identity; otherwise it prints a one-line note that only
the checksum was checked.

## Environment

- `PLUGINSPECTOR_BINARY`: path to a binary to run instead of downloading one (air-gapped
  machines, tests, local builds).
- `XDG_CACHE_HOME`: where the binary cache lives.

## More

Documentation, the rule catalog and the client support matrix:
https://github.com/pluginspector/pluginspector

License: Apache-2.0.
