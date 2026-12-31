# Releasing PluginSpector

A release is one tag, `v<version>`. Pushing it runs `.github/workflows/release.yml`, which:

1. checks that the tag, `python/src/pluginspector/__init__.py`, `ts/packages/npm-cli/package.json`
   and the top heading of `CHANGELOG.md` all name the same version;
2. builds the sdist and wheel with `uv build` and runs the whole test suite against the
   built wheel; exports a CycloneDX SBOM of the runtime dependencies;
3. builds the five standalone binaries (`binaries.yml`), smoke-tests each one, and signs
   each with Sigstore through GitHub's build-provenance attestation;
4. publishes the GitHub Release: binaries, `.sha256` files, `.sigstore.json` bundles, the
   sdist and wheel, the SBOM and `SHA256SUMS`, with the changelog section as notes;
5. publishes to PyPI with trusted publishing (no token in the repository);
6. publishes the npm launcher with provenance, unless that version is already on npm;
7. publishes `server.json` to the official MCP Registry.

The GitHub Release is created as soon as the Python package passes, and neither PyPI nor
npm waits for the binaries: npm publishes right after PyPI. Each binary build attaches its
own files when it finishes. If a build is cancelled, re-run just that job: it attaches its
binary, and `SHA256SUMS` is rebuilt after it. Until then, `npx` users on that platform get
the `uvx` fallback. There are no macOS binaries: on a Mac the launcher always uses `uvx`.

## One-time setup

Do these once, before the first tagged release.

### 1. Move the repository into the organization

The release URLs, the PyPI trusted publisher and the launcher's `RELEASE_REPO`
(`ts/packages/npm-cli/src/platform.ts`) all name `pluginspector/pluginspector`.

- GitHub: Settings → General → Danger Zone → Transfer, from `nach-os/PluginSpector` to the
  `pluginspector` organization, then rename it to `pluginspector`. GitHub keeps redirects
  from the old name for git and web URLs.
- Update local remotes: `git remote set-url origin git@github.com:pluginspector/pluginspector.git`.

### 2. Repository features

Settings → General: enable **Discussions** (the issue chooser links to it) and, under
Security, **Private vulnerability reporting** (SECURITY.md and the issue chooser point
there).

Settings → Pages: set the source to **GitHub Actions**. Do this before the first tag: without
it the `deploy` job fails with a 404. The root address, `pluginspector.github.io`, belongs to
the landing page in its own repository; the docs live one level below it. The docs site
(`https://pluginspector.github.io/pluginspector/`) is built by `pages.yml` from
each release's tag. The job runs on `main`, which is what the `github-pages` environment allows
by default, so leave its deployment branches as they are. To deploy by hand, run the `pages`
workflow from the Actions tab.

### 3. Allow the actions the workflows use

Organization → Settings → Actions → General → Allow select actions. The workflows pin every
action by commit SHA and use only:

- `actions/checkout`, `actions/setup-node`, `actions/upload-artifact`,
  `actions/download-artifact`, `actions/attest-build-provenance`,
  `actions/upload-pages-artifact`, `actions/deploy-pages` (GitHub-owned)
- `astral-sh/setup-uv`
- `pypa/gh-action-pypi-publish`
- `docker/setup-qemu-action`, `docker/setup-buildx-action`, `docker/login-action`,
  `docker/build-push-action` (container image)
- `sigstore/cosign-installer` (image signing)

### 4. Create the deployment environments

Repository → Settings → Environments:

- `pypi`: add a required reviewer (yourself) so a tag cannot publish without a click.
- `npm`: the same, plus the `NPM_TOKEN` secret below.
- `homebrew`: a required reviewer, plus the optional `HOMEBREW_TAP_TOKEN` secret below.
- `vscode`, `open-vsx` and `action`: a required reviewer each, plus the optional secrets in
  section 8.
- `ghcr`: a required reviewer. No secret: the job pushes with the workflow's own token. After
  the first push, set the `pluginspector` package on GHCR to public (Organization →
  Packages → pluginspector → Package settings → Change visibility) and link it to the
  repository.

### 5. Homebrew tap (optional)

Create the public repository `pluginspector/homebrew-tap` with an empty `Formula/` folder.
Then create a fine-grained token with Contents read and write on that repository only, and
save it as `HOMEBREW_TAP_TOKEN` in the `homebrew` environment. Without it, the release still
attaches `pluginspector.rb` and logs a notice. Run `brew install pluginspector/tap/pluginspector`
once after the first release to check it, then add that line to the install sections of
`README.md` and `docs/getting-started.md`: they leave Homebrew out until the tap is real.

### 6. PyPI trusted publisher

The `pluginspector` project already exists on PyPI (the 0.0.0 placeholder). On
pypi.org → Your projects → pluginspector → Publishing → Add a trusted publisher → GitHub:

| Field | Value |
|---|---|
| Owner | `pluginspector` |
| Repository | `pluginspector` |
| Workflow | `release.yml` |
| Environment | `pypi` |

No API token is stored anywhere. Revoke any token that was used for the placeholder.

### 7. npm

Pick one:

- **Trusted publishing (preferred).** On npmjs.com → pluginspector → Settings → Trusted
  publishing, add GitHub Actions with organization `pluginspector`, repository
  `pluginspector`, workflow `release.yml`, environment `npm`. Leave `NPM_TOKEN` unset: npm
  uses the workflow's OIDC identity.
- **Token.** Create a granular access token with publish rights on `pluginspector` only,
  with "bypass 2FA" for automation, and save it as the `NPM_TOKEN` secret of the `npm`
  environment. Granular tokens expire: note the date.

If the package name is not yet yours on npm, publish the first version by hand (below).

### 8. VS Code Marketplace, Open VSX and the Action listing (optional)

Each of these jobs logs `::notice::<SECRET> not set; skipping` and succeeds while its
secret is missing, so set them up when you are ready; the `.vsix` is attached to every
release either way.

- **Visual Studio Marketplace.** Create the publisher `pluginspector` at
  <https://marketplace.visualstudio.com/manage> (it must match `publisher` in
  `ts/packages/vscode/package.json`). Create an Azure DevOps personal access token with
  the Marketplace → Manage scope, for all accessible organizations, and save it as
  `VSCE_PAT` in the `vscode` environment.
- **Open VSX.** Sign in at <https://open-vsx.org> with GitHub, sign the publisher
  agreement, create an access token, and claim the namespace once:
  `npx ovsx@1.6.0 create-namespace pluginspector -p <token>`. Save the token as `OVSX_PAT`
  in the `open-vsx` environment.
- **GitHub Action listing.** The Marketplace lists an action only from a repository's root,
  so the release mirrors `ts/packages/action` to `pluginspector/action`. Create that
  public repository (empty), then a fine-grained token with Contents read and write on it
  only, saved as `ACTION_REPO_TOKEN` in the `action` environment. After the first release,
  open `action.yml` in that repository on github.com and choose "Publish this Action to
  the GitHub Marketplace". Each release then tags `v<version>` there and moves `v<major>`.

### 9. MCP Registry

Nothing to set up: `mcp-registry.yml` publishes `server.json` after npm and signs in as this
GitHub organization, without a token. Its environment, `mcp-registry`, is created by the first
run; add a required reviewer there if you want to approve it by hand. If the job fails, run the
`mcp-registry` workflow from the Actions tab.

## Every release

1. Make sure `main` is green in CI.
2. Pick the version (semver: a new rule or client is a minor bump; rule fixes are a patch).
3. Bump it in both places:
   - `python/src/pluginspector/__init__.py`: `__version__ = "<version>"`
   - `ts/packages/npm-cli/package.json`: `"version": "<version>"`, then `cd ts && npm install`
     to refresh `package-lock.json`.
   - every other pin, `server.json` included: `tests/test_versions.py` names the ones that are left.
4. Add a `## <version>` section at the top of `CHANGELOG.md`.
5. Run the local checks:

   ```sh
   make test lint docs-check ts-test repro
   cd python && uv run pytest tests/test_versions.py
   ```

6. Commit, then tag and push:

   ```sh
   git tag -s v<version> -m "PluginSpector <version>"
   git push origin main v<version>
   ```

7. Approve the deployments when the workflow asks: `pypi`, `npm`, `ghcr`, `homebrew`,
   `vscode`, `open-vsx` and `action`.
8. Check the results:
   - `uvx pluginspector@<version> --version`
   - `npx pluginspector@<version> --version` (downloads and verifies the binary)
   - `docker run --rm ghcr.io/pluginspector/pluginspector:<version> --version`, and
     `cosign verify ghcr.io/pluginspector/pluginspector:<version>
     --certificate-identity-regexp '^https://github.com/pluginspector/pluginspector/'
     --certificate-oidc-issuer https://token.actions.githubusercontent.com`
   - `brew install pluginspector/tap/pluginspector` (when the tap token is set)
   - the GitHub Release lists:
     - 5 binaries, each with its `.sha256` and `.sigstore.json`;
     - the sdist, the wheel and the Python SBOM, with one `pluginspector-<version>-python.sigstore.json`;
     - the npm SBOMs (`pluginspector-{npm-cli,action,vscode}-<version>.cdx.json`) and their
       bundle;
     - `pluginspector-vscode-<version>.vsix` and its bundle;
     - `pluginspector.rb`, `benchmarks.json`, `benchmarks.md` and `SHA256SUMS`.
   - `gh attestation verify <file> --repo pluginspector/pluginspector` for any of them.
   - The VS Code Marketplace, Open VSX and `pluginspector/action` show the new version
     (when their secrets are set).

## Publishing npm by hand

Only for the first release (to claim the name) or if the workflow's npm job cannot run.
The GitHub Release for that version must already exist, or `npx pluginspector` will fail
to download its binary.

```sh
cd ts && npm ci && npm test
cd packages/npm-cli
npm publish --access public --otp=<code from your authenticator>
```

A later tag of the same version is skipped by the workflow's npm job.

## If something goes wrong

- **Version mismatch:** fix the versions, delete the tag (`git push --delete origin v<version>`,
  `git tag -d v<version>`), tag again.
- **A binary build failed or was cancelled:** re-run just that job from the run page
  ("Re-run failed jobs"). It attaches its files to the existing release and the
  `checksums` job runs again. The GitHub Release and PyPI are not affected.
- **Bad release on PyPI or npm:** versions cannot be reused. Yank it
  (`pypi.org` → Manage → Yank; `npm deprecate pluginspector@<version> "<reason>"`) and
  release a patch.
