# Signature pack

YARA rules that PluginSpector matches against every file of a plugin (rule SG1). They were
written for this project and look for the marks of known attack tooling: reverse shells,
droppers, coin miners, credential stealers and web shells.

Each rule carries this metadata:

| Key | Meaning |
|---|---|
| `severity` | `critical`, `high`, `medium` or `low`: the severity of the SG1 finding (default `high`). |
| `description` | One line: what the match means. Shown in the finding. |
| `author` | Who wrote the rule. |
| `reference` | A page that explains the technique. |

The rule's name appears in the finding, so keep names stable and descriptive.

## Your own rules

Set `PLUGINSPECTOR_SIGNATURES_DIR` to a folder of `*.yar` files to add them to the built-in
pack. A file that does not compile is reported as a completeness issue
(`signatures_invalid`); the other files still load.

Rules may use the external variable `extension`: the file's extension in lower case, with
the dot (`".js"`), or `""` when it has none.

## Writing rules

- Match on behaviour, not on words: a README that mentions `xmrig` is not a miner.
- Prefer two signals together (a credential path and an upload call) over one.
- Test data must be defanged: documentation addresses (`203.0.113.0/24`) and `.invalid` hosts.
