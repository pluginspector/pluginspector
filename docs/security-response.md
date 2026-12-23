# Security response

How a vulnerability report against PluginSpector is handled. [SECURITY.md](../SECURITY.md)
says what is in scope: the scanner itself (a crafted plugin that makes PluginSpector run
code, read or write outside the scanned tree, hang, or print terminal escape sequences) and
detection bypasses that hide a clearly malicious plugin. Findings about third-party plugins
are not.

The clock starts when the report arrives. We publish a fix and an advisory within 90 days,
or earlier once a fix is released. The maintainer owns every step unless it says otherwise.

| Step | Owner | Clock |
|---|---|---|
| 1. Receive | maintainer | day 0 |
| 2. Acknowledge | maintainer | within 7 days |
| 3. Triage and severity | maintainer, reporter | within 14 days |
| 4. Fix in private | maintainer (any collaborator added to the advisory) | as severity demands |
| 5. CVE | maintainer, through GitHub | with the fix |
| 6. Coordinated release | maintainer | agreed with the reporter, by day 90 |
| 7. Publish and credit | maintainer | the release day |
| 8. Post-mortem | maintainer | within 14 days of the release |

## 1. Receive

Reports arrive through private vulnerability reporting (repository → Security → Advisories
→ the report). GitHub opens a draft security advisory with the report in it. A report that
arrives another way (email, a public issue) is moved there: open a draft advisory yourself
and, for a public issue, hide its content and ask the reporter to continue in the advisory.

## 2. Acknowledge, within 7 days

Reply in the advisory:

> Thank you for the report. We have received it and will confirm whether we can reproduce
> it within 14 days. Please keep it private while we work on it; we aim to release a fix
> and publish the advisory within 90 days of today, crediting you unless you prefer
> otherwise.

## 3. Triage and severity

- Reproduce it with a failing test, on a local branch that is never pushed.
- Decide: in scope or not (SECURITY.md); a detection bypass is in scope only if it hides a
  clearly malicious plugin.
- Score it with CVSS 4.0 in the advisory form, and set the affected versions (every 1.x
  release up to the current one, unless the bug arrived later) and the patched version.
- List the affected packages: `pluginspector` on PyPI and on npm. In the description, also
  name the other channels that carry the same code: the standalone binaries, the container
  image, the Homebrew formula, the GitHub Action and the VS Code extension.
- Out of scope or not reproducible: say why in the advisory and close it.

## 4. Fix in private

- In the draft advisory, choose "Start a temporary private fork". Push the fix and its
  test there only; never to a public branch before the release.
- The fix goes to the latest minor version as a patch release (`1.y.z+1`).
- It comes with the test that reproduces the issue. Where the issue got past more than one
  layer of defence, add a test that fails when each layer is removed on its own.
- Run the full checks on the fork (CI does not run on temporary forks): `make test lint
  docs-check ts-test repro`.

## 5. CVE

Request a CVE from the draft advisory ("Request CVE"). GitHub is the CNA; the ID arrives
in the advisory, usually within days. Put it in the changelog entry.

## 6. Coordinated release

- Agree the release date with the reporter in the advisory.
- Merge the private fork from the advisory, then tag and release the patch as usual
  ([release checklist](release-checklist.md)) in the same sitting: the fix is public from
  the merge. The changelog entry says "Security" and names the advisory and CVE.
- Every channel is fixed by the same release; the npm launcher and the Action use the fixed
  binary once it is attached.

## 7. Publish and credit

Publish the advisory once the release is live on PyPI. Credit the reporter in the
advisory's credits field and in the changelog, unless they asked not to be named. The
advisory text says what an attacker could do, which versions and channels are affected, the
fixed version, and how to upgrade (`pipx upgrade pluginspector`, `brew upgrade
pluginspector`, a new image tag, a new Action version).

## 8. Post-mortem

Add a short note under the release in `CHANGELOG.md`: what was wrong, how it was found, and
what now prevents it (the test, the rule, the check). Fix any gap found in this process
here.

## Open

- A second person with the security manager role, so a report is acknowledged within 7
  days when the maintainer is away (found in the December 2026 dry run).

## Dry runs

- [December 2026](security/2026-12-dry-run.md): a planted archive-extraction escape.
