"""YAML loading that refuses alias bombs and unsafe tags."""

from __future__ import annotations

from typing import Any

import yaml

MAX_ALIASES = 100


def load_yaml(text: str) -> Any:
    aliases = 0
    for event in yaml.parse(text, Loader=yaml.SafeLoader):
        if isinstance(event, yaml.AliasEvent):
            aliases += 1
            if aliases > MAX_ALIASES:
                raise ValueError("yaml_too_complex")
    try:
        return yaml.load(text, Loader=yaml.SafeLoader)  # noqa: S506 - SafeLoader
    except yaml.constructor.ConstructorError as exc:
        raise ValueError("yaml_unsafe_tag") from exc
