import json
from pathlib import Path

from pluginspector.ir.marketplace import Marketplace, expand_marketplace, parse_marketplace
from pluginspector.models import MarketplaceEntry

M = Path(__file__).resolve().parents[1] / "fixtures" / "marketplaces"
CLAUDE = ".claude-plugin/marketplace.json"
CODEX = ".agents/plugins/marketplace.json"


def _mp(fixture: str, rel: str) -> Marketplace:
    return parse_marketplace(json.loads((M / fixture / rel).read_text()), rel)


def test_claude_marketplace_entries() -> None:
    mp = _mp("claude", CLAUDE)
    assert mp.name == "demo-claude"
    assert [(e.name, e.source_kind, e.location, e.ref) for e in mp.entries] == [
        ("a", "local", "./plugins/a", None),
        ("gh", "github", "o/r", "v1"),
        ("u", "url", "https://example.com/p.git", None),
        ("sub", "git-subdir", "https://example.com/mono.git//plugins/s", "main"),
    ]
    assert mp.entries[1].sha == "0123456789abcdef0123456789abcdef01234567"


def test_codex_marketplace_entries() -> None:
    mp = _mp("codex", CODEX)
    assert [(e.name, e.source_kind, e.location) for e in mp.entries] == [
        ("x", "local", "./plugins/x"),
        ("y", "local", "./plugins/x"),
        ("n", "npm", "@o/plug"),
    ]
    assert mp.entries[0].policy_installation == "INSTALLED_BY_DEFAULT"
    assert mp.entries[2].version == "2.0.0"


def test_copilot_marketplace_entries() -> None:
    mp = _mp("copilot", ".github/plugin/marketplace.json")
    assert [(e.name, e.source_kind) for e in mp.entries] == [("c", "local")]


def test_codex_path_from_repo_root() -> None:
    expanded, errors = expand_marketplace(M / "codex", _mp("codex", CODEX))
    assert [(e.name, p) for e, p in expanded] == [
        ("x", M / "codex" / "plugins" / "x"),
        ("y", M / "codex" / "plugins" / "x"),
    ]
    assert errors == ["n: remote source not fetched (use --follow-sources)"]


def test_local_escape_rejected(tmp_path: Path) -> None:
    entry = MarketplaceEntry(marketplace="m", name="evil", source_kind="local", location="../../x")
    _, errors = expand_marketplace(tmp_path, Marketplace(name="m", path=CLAUDE, entries=[entry]))
    assert errors == ["evil: source path escapes marketplace root"]


def test_remote_not_fetched_message() -> None:
    _, errors = expand_marketplace(M / "claude", _mp("claude", CLAUDE))
    assert errors == [
        "gh: remote source not fetched (use --follow-sources)",
        "u: remote source not fetched (use --follow-sources)",
        "sub: remote source not fetched (use --follow-sources)",
    ]


def test_bad_entries_skipped() -> None:
    mp = parse_marketplace(
        {"name": "m", "plugins": [1, {"name": "q"}, {"source": "./x"}]}, "m.json"
    )
    assert mp.entries == []
