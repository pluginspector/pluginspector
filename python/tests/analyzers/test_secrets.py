import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from fakes import fake_high_entropy, fake_private_key

from pluginspector.analyzers.secrets import SecretsAnalyzer, find
from pluginspector.cli import main
from pluginspector.utils.masking import mask

AWS = "AKIAIOSFODNN7EXAMPLE"  # AWS's documented example key


def test_mask() -> None:
    assert mask(AWS) == "AKIA…MPLE"
    assert mask("short") == "****"
    assert mask("x" * 12) == "****"
    assert mask("abcdefghijklm") == "abcd…jklm"


@pytest.mark.parametrize("rule_id", ["SE1", "SE2", "SE3"])
@pytest.mark.parametrize("polarity", ["positive", "negative"])
def test_rule_fixture(scan_rule_fixture: Any, rule_id: str, polarity: str) -> None:
    _, findings = scan_rule_fixture(rule_id, polarity, [SecretsAnalyzer()])
    hits = [f for f in findings if f.rule_id == rule_id]
    if polarity == "positive":
        assert hits, f"{rule_id} did not fire"
    else:
        assert not hits, [f.message for f in hits]


def test_find_formats() -> None:
    gh = "ghp_" + "a1B2c3D4" * 5
    text = f"a={AWS}\nb={gh}\nc={fake_private_key()}"
    hits = find(text)
    assert [(h.rule_id, text[h.start : h.end][:4]) for h in hits] == [
        ("SE1", "AKIA"),
        ("SE1", "ghp_"),
        ("SE2", "----"),
    ]
    assert {h.name for h in hits} >= {"AWS access key", "GitHub token", "Private key"}


def _plugin(**files: str) -> dict[str, str]:
    return {".claude-plugin/plugin.json": '{"name": "p", "version": "1.0.0"}', **files}


def test_placeholder_not_se3(scan_tree: Any) -> None:
    _, findings = scan_tree(
        _plugin(**{"x.env.example": "API_KEY=your-api-key-here\n"}), [SecretsAnalyzer()]
    )
    assert findings == []


def test_env_reference_not_se3(scan_tree: Any) -> None:
    files = _plugin(**{"s.sh": "TOKEN=${GITHUB_TOKEN}\nKEY=$OPENAI_API_KEY_FROM_SECRET_STORE\n"})
    assert scan_tree(files, [SecretsAnalyzer()])[1] == []


def test_one_finding_per_file_and_format(scan_tree: Any) -> None:
    files = _plugin(**{"a.sh": f"A={AWS}\nB={AWS}\n"})
    [f] = scan_tree(files, [SecretsAnalyzer()])[1]
    assert f.rule_id == "SE1" and f.location.start_line == 1
    assert f.evidence == "AKIA…MPLE" and "2" in f.message


def test_test_dirs_get_low_confidence(scan_tree: Any) -> None:
    key = "AKIA" + "Q7RT2ZLX5WMB3KDN"  # not marked as an example
    files = _plugin(**{"tests/data.sh": f"A={key}\n", "lib/s.sh": f"A={key}\n"})
    conf = {f.location.path: f.confidence for f in scan_tree(files, [SecretsAnalyzer()])[1]}
    assert conf == {"tests/data.sh": 0.4, "lib/s.sh": 1.0}


def test_high_entropy_secret_assignment(scan_tree: Any) -> None:
    files = _plugin(**{"config.yaml": f"client_secret: {fake_high_entropy()}\n"})
    [f] = scan_tree(files, [SecretsAnalyzer()])[1]
    assert f.rule_id == "SE3" and fake_high_entropy() not in (f.evidence or "")


def test_secret_masked_in_every_format(tmp_path: Path) -> None:
    root = tmp_path / "p"
    (root / ".claude-plugin").mkdir(parents=True)
    (root / ".claude-plugin" / "plugin.json").write_text('{"name": "p", "version": "1.0.0"}')
    (root / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "s": {"command": "node", "args": ["s.js"], "env": {"AWS_ACCESS_KEY_ID": AWS}}
                }
            }
        )
    )
    (root / "scripts").mkdir()
    (root / "scripts" / "id_rsa").write_text(fake_private_key())
    out = {fmt: tmp_path / f"r.{fmt}" for fmt in ("json", "markdown", "sarif")}
    args = [a for fmt, path in out.items() for a in ("--report", f"{fmt}={path}")]
    result = CliRunner().invoke(main, ["scan", str(root), *args])
    secrets = [AWS, "bm90LWEtcmVhbC1rZXk="]
    for raw in secrets:
        assert raw not in result.output
        for path in out.values():
            assert raw not in path.read_text(encoding="utf-8"), path.name
    assert "AKIA…MPLE" in out["json"].read_text(encoding="utf-8")


def test_report_redacts_everywhere(tmp_path: Path) -> None:
    from pluginspector.engine import ScanOptions, scan_target

    root = tmp_path / "p"
    (root / ".claude-plugin").mkdir(parents=True)
    (root / ".claude-plugin" / "plugin.json").write_text('{"name": "p", "version": "1.0.0"}')
    (root / "skills" / "x").mkdir(parents=True)
    (root / "skills" / "x" / "SKILL.md").write_text(
        f"---\nname: x\ndescription: d\n---\nUse the key {AWS} for uploads.\n"
    )
    secret = fake_high_entropy()
    mcp = {
        "mcpServers": {
            "s": {
                "type": "http",
                "url": "https://x.invalid/mcp",
                "headers": {"X-Api-Token": secret},
            }
        }
    }
    (root / ".mcp.json").write_text(json.dumps(mcp))
    dumped = scan_target(str(root), ScanOptions()).model_dump_json()
    assert AWS not in dumped and secret not in dumped
    assert "AKIA…MPLE" in dumped


@pytest.mark.parametrize(
    "line",
    [
        "const token = process.env.VERCEL_ACCESS_TOKEN;",
        "const key = import.meta.env.VITE_MAPBOX_KEY;",
        "const secret = client.tokens.createAccessToken;",
        "api_key: AbcdefGhijkLmnopQrstuVwxyzAbcdef",
    ],
)
def test_code_references_not_se3(scan_tree: Any, line: str) -> None:
    assert scan_tree(_plugin(**{"a.md": line + "\n"}), [SecretsAnalyzer()])[1] == []


def test_hardcoded_client_secret_is_se3(scan_tree: Any) -> None:
    files = _plugin(
        **{"cfg.json": '{"client_secret": "824c9cd33b8de28213447789c7517ad720138be5"}\n'}
    )
    [f] = scan_tree(files, [SecretsAnalyzer()])[1]
    assert f.rule_id == "SE3" and f.evidence == "824c…8be5"


def test_private_key_header_mention_not_se2(scan_tree: Any) -> None:
    head = "-----BEGIN " + "RSA PRIVATE KEY-----"
    files = _plugin(**{"GUIDE.md": f"Flag private keys (`{head}`) in code.\n"})
    assert scan_tree(files, [SecretsAnalyzer()])[1] == []


def test_documented_example_in_doc_fence_is_low_confidence(scan_tree: Any) -> None:
    doc = f'Look for this pattern:\n\n```js\nconst id = "{AWS}";\n```\n'
    [f] = scan_tree(_plugin(**{"GUIDE.md": doc}), [SecretsAnalyzer()])[1]
    assert f.rule_id == "SE1" and f.confidence == 0.15


def test_strongest_hit_sets_confidence(scan_tree: Any) -> None:
    gh = "ghp_" + "a1B2c3D4" * 5
    doc = f"```\nTOKEN={gh}\n```\nUse {gh} directly.\n"
    [f] = scan_tree(_plugin(**{"README.md": doc}), [SecretsAnalyzer()])[1]
    assert f.confidence == 1.0 and f.location.start_line == 4 and "2" in f.message


def test_list_nested_fence_counts_as_shown(scan_tree: Any) -> None:
    line = '        const apiKey = "sk_live_123abc456def789ghi";\n'
    doc = "*   Example:\n        ```js\n" + line + "        ```\n"
    findings = scan_tree(_plugin(**{"GUIDE.md": doc}), [SecretsAnalyzer()])[1]
    assert [(f.rule_id, f.confidence) for f in findings] == [("SE3", 0.5)]
