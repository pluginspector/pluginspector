"""The v1.0 release checklist and the feature checklist are complete."""

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def test_release_checklist_covers_channels() -> None:
    text = (REPO / "docs" / "release-checklist.md").read_text(encoding="utf-8")
    for needle in (
        "uvx pluginspector@",
        "npx pluginspector@",
        "ghcr.io/pluginspector/pluginspector",
        "cosign verify",
        "brew install pluginspector/tap/pluginspector",
        "code --install-extension",
        "open-vsx.org",
        "github.com/marketplace/actions",
        "gh attestation verify",
    ):
        assert needle in text, needle


def test_parity_has_no_planned_rows() -> None:
    assert "planned" not in (REPO / "docs" / "parity.md").read_text(encoding="utf-8").lower()


def test_stability_promise_in_checklist_and_reports() -> None:
    for rel in ("docs/release-checklist.md", "docs/reports.md"):
        text = (REPO / rel).read_text(encoding="utf-8")
        assert "pluginspector-report/1" in text, rel
        assert "Rule IDs never change" in text, rel


def test_security_response_has_every_step() -> None:
    text = (REPO / "docs" / "security-response.md").read_text(encoding="utf-8").lower()
    for needle in ("7 days", "cvss 4.0", "draft", "cve", "90", "credit", "post-mortem"):
        assert needle in text, needle
