"""Every fixture scans cleanly through the CLI; plugin fixtures match their golden JSON."""

import json
import os
import re
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from click.testing import CliRunner

from pluginspector.cli import main
from pluginspector.schema_export import export_report_schema

TESTS = Path(__file__).resolve().parent.parent
FIX = TESTS / "fixtures"
GOLDEN = TESTS / "golden"
PLUGINS = sorted(p for p in (FIX / "plugins").iterdir() if p.is_dir())
RULE_CASES = sorted(p for p in (FIX / "rules").glob("*/*") if p.is_dir())
SCHEMA = export_report_schema()


def _scan_json(path: Path) -> tuple[int, Any]:
    r = CliRunner().invoke(main, ["scan", str(path), "--format", "json"])
    return r.exit_code, json.loads(r.stdout) if r.stdout else None


@pytest.mark.parametrize("path", PLUGINS + RULE_CASES, ids=lambda p: str(p.relative_to(FIX)))
def test_every_fixture_scans(path: Path) -> None:
    code, doc = _scan_json(path)
    assert code in (0, 1), f"exit {code}"
    jsonschema.validate(doc, SCHEMA)


_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T[\d:.]+(Z|[+-]\d{2}:\d{2})$")


def normalize(node: Any, root: str) -> Any:
    """Replace values that change from run to run with fixed placeholders."""
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            if k in ("generated_at", "fetched_at") and isinstance(v, str) and _TIME.match(v):
                out[k] = f"<{k}>"
            else:
                out[k] = normalize(v, root)
        return out
    if isinstance(node, list):
        return [normalize(v, root) for v in node]
    if isinstance(node, str):
        return node.replace(root, "<root>")
    return node


@pytest.mark.parametrize("path", PLUGINS, ids=lambda p: p.name)
def test_golden_json(path: Path) -> None:
    _, doc = _scan_json(path)
    doc["tool"]["version"] = "<version>"
    for pr in doc["plugins"]:
        # The plugin id hashes the target as given (an absolute path here), so it depends
        # on where the repository is checked out.
        pr["plugin"]["id"] = "<id>"
    got = normalize(doc, str(path))
    golden = GOLDEN / f"{path.name}.json"
    if os.environ.get("PLUGINSPECTOR_UPDATE_GOLDEN") == "1":
        golden.write_text(json.dumps(got, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    assert golden.is_file(), f"missing golden {golden.name}; set PLUGINSPECTOR_UPDATE_GOLDEN=1"
    assert got == json.loads(golden.read_text(encoding="utf-8"))
