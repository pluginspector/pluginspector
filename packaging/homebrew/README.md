# Homebrew

PluginSpector is installed with Homebrew from its own tap:

```sh
brew install pluginspector/tap/pluginspector
```

The formula is not kept in this repository. Each release generates it
(`scripts/gen_homebrew.py`) from two inputs:

- the sdist that PyPI serves for that version, by URL and SHA-256;
- `python/uv.lock`: one `resource` per runtime dependency, with the sdist URL and hash
  recorded in the lock.

The release attaches it to the GitHub release as `pluginspector.rb`. When the
`HOMEBREW_TAP_TOKEN` secret is set, the release also commits it to
[`pluginspector/homebrew-tap`](https://github.com/pluginspector/homebrew-tap) as
`Formula/pluginspector.rb`.

To build the formula by hand (from `python/`):

```sh
uv run python ../scripts/gen_homebrew.py --version 1.2.3 \
  --sdist-url https://files.pythonhosted.org/.../pluginspector-1.2.3.tar.gz \
  --sdist-sha256 <sha256> --out pluginspector.rb
brew install --build-from-source ./pluginspector.rb && brew test pluginspector
```
