SU8 needs the dependency's code, which is fetched from the registry with
`--inspect-dependencies`. The fixtures declare one dependency each; `tests/ingest/test_isolate.py`
serves the package archives from a fake registry: `fetch-runner` runs fetched input through
`child_process.exec` (positive), `plain-helper` only formats strings (negative).
