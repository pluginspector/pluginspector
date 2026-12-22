"""Export the JSON Schema of the report from the pydantic models."""

from __future__ import annotations

import json
import sys
from typing import Any

from pluginspector.models import Report


def export_report_schema() -> dict[str, Any]:
    return Report.model_json_schema(by_alias=True, mode="serialization")


def main() -> None:
    sys.stdout.write(json.dumps(export_report_schema(), indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
