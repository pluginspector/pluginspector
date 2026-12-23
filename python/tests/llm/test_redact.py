from pathlib import Path

from pluginspector.llm.redact import redact_for_llm

AWS = "AKIAIOSFODNN7EXAMPLE"
GH = "ghp_" + "a1B2c3D4" * 5


def test_secrets_masked() -> None:
    out = redact_for_llm(f"key={AWS}\ntoken: {GH}\n")
    assert AWS not in out and GH not in out
    assert "key=" in out and "token:" in out


def test_emails_replaced() -> None:
    out = redact_for_llm("mail dev@example.invalid or Jane.Doe+x@corp.example.invalid now")
    assert "dev@example.invalid" not in out and "Jane.Doe" not in out
    assert out.count("<email>") == 2
    keep = "npm i @types/node user@1.2.3 git@github.com:org/repo.git"
    assert redact_for_llm(keep) == keep


def test_home_paths() -> None:
    out = redact_for_llm(
        "/Users/alice/x.txt /home/bob/.ssh/id_rsa C:\\Users\\carol\\a C:/Users/dave/b"
    )
    assert out == "~/x.txt ~/.ssh/id_rsa ~\\a ~/b"


def test_current_home_replaced() -> None:
    home = str(Path.home())
    assert redact_for_llm(f"{home}/notes") == "~/notes"


def test_plugin_root_replaced(tmp_path: Path) -> None:
    root = tmp_path / "plug"
    root.mkdir()
    assert redact_for_llm(f"see {root}/hooks/run.sh", root) == "see <plugin>/hooks/run.sh"


def test_plain_text_unchanged() -> None:
    text = "Formats Markdown tables.\nrun: prettier --write ."
    assert redact_for_llm(text) == text
