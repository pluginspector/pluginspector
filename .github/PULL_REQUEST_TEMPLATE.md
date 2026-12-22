## What this changes

<!-- One or two sentences. Link the issue: "Fixes #123". -->

## Why

<!-- The problem it solves, or the attack / false positive it addresses. -->

## How it was tested

<!-- The test or fixture that failed before this change and passes now. -->

## Checklist

- [ ] `make test lint docs-check` passes (and `make ts-test` if `ts/` changed)
- [ ] New or changed rule: catalog entry, positive and negative fixtures, `make docs`
- [ ] Output changed on purpose: golden files regenerated and reviewed
- [ ] `models.py` changed: `make schema` run
- [ ] No scanned content is executed; any new parser has size/depth/time limits
- [ ] Test data is defanged (`.invalid` hosts, no working payloads, no real secrets)
- [ ] `CHANGELOG.md` updated for user-visible changes
