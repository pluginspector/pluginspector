import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from pluginspector.cli import main

FIX = Path(__file__).resolve().parent / "fixtures" / "plugins"


def invoke(*args: str) -> Any:
    return CliRunner().invoke(main, list(args))


def _home(tmp_path: Path) -> tuple[Path, Path]:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "inv", Path(__file__).parent / "ingest" / "test_inventory.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.make_home(tmp_path)  # type: ignore[no-any-return]


def test_inventory_cli_counts(tmp_path: Path) -> None:
    home, project = _home(tmp_path)
    r = invoke("inventory", "--home", str(home), "--project", str(project), "--format", "json")
    assert r.exit_code == 0, r.output
    doc = json.loads(r.stdout)
    assert doc["target"] == "installed"
    assert len(doc["plugins"]) == 5
    targets = sorted(p["plugin"]["targets"][0] for p in doc["plugins"])
    assert targets == ["bob", "bob", "claude", "copilot", "gemini"]


@pytest.mark.parametrize("fmt", ["terminal", "agent"])
def test_inventory_says_so_when_nothing_is_installed(fmt: str, tmp_path: Path) -> None:
    home = str(tmp_path)
    r = invoke("inventory", "--home", home, "--project", home, "--format", fmt)
    assert r.exit_code == 0, r.output
    assert r.stdout.strip() == "No plugins found, so nothing was checked."


def test_inventory_client_filter(tmp_path: Path) -> None:
    home, project = _home(tmp_path)
    r = invoke("inventory", "--home", str(home), "--client", "gemini", "--format", "json")
    assert [p["plugin"]["name"] for p in json.loads(r.stdout)["plugins"]] == ["y"]


def test_rules_explain_mf2() -> None:
    r = invoke("rules", "explain", "MF2")
    assert r.exit_code == 0
    assert "MF2" in r.stdout and "critical" in r.stdout.lower()
    assert "outside" in r.stdout


def test_rules_explain_unknown_exits_2() -> None:
    r = invoke("rules", "explain", "ZZ9")
    assert r.exit_code == 2


def test_rules_list_json() -> None:
    r = invoke("rules", "list", "--format", "json")
    rules = json.loads(r.stdout)
    assert {"MF1", "CX4"} <= {x["id"] for x in rules}


def test_card_command() -> None:
    r = invoke("card", str(FIX / "claude-basic"), "--platform", "claude")
    assert r.exit_code == 0
    assert "runs automatically: SessionStart hook" in r.stdout
    assert "Verdict" not in r.stdout
