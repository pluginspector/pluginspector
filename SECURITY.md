# Security policy

## Supported versions

| Version | Security fixes |
|---|---|
| 1.x (latest minor) | yes |
| 0.x | no: upgrade to 1.x |

A fix ships as a patch release of the latest minor version.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private vulnerability reporting ("Security" tab → "Report a vulnerability"). Do not open a public issue.

We acknowledge reports within 7 days and follow a 90-day disclosure timeline: we publish a fix and an advisory within 90 days of the report, or earlier once a fix is released. How a report is handled, step by step: [docs/security-response.md](docs/security-response.md).

## Scope

In scope: the scanner itself (for example, a crafted plugin that makes PluginSpector execute code, read files outside the scanned tree, hang, or print terminal escape sequences), and detection bypasses that hide a clearly malicious plugin.

Out of scope: findings about third-party plugins. Report those to the plugin's author or marketplace.
