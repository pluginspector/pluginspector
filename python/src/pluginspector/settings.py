"""A person's own defaults for `pluginspector scan`, written by `pluginspector setup`.

Read only from the user's configuration folder, never from a scanned plugin or repository. A
value typed on the command line wins over it, and each scan says that it was used. The LLM review
cannot be saved here: it sends plugin text away, so it is asked for on every scan.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from pluginspector.parse.safe_yaml import load_yaml

OFF = "PLUGINSPECTOR_NO_SETTINGS"
# setting -> (scan parameter, type)
KEYS: dict[str, tuple[str, type]] = {
    "platform": ("platforms", str),
    "fail-on": ("fail_on", str),
    "fail-on-incomplete": ("fail_on_incomplete", bool),
    "details": ("details", bool),
    "online": ("online", bool),
    "osv-db": ("osv_db", str),
    "inspect-dependencies": ("inspect_dependencies", bool),
    "follow-links": ("follow_links", bool),
}
_HEAD = (
    "# Your defaults for `pluginspector scan`. Change them with `pluginspector setup`.\n"
    "# A value you type wins. To scan once without this file: pluginspector --no-settings ./x\n"
)


class SettingsError(Exception):
    pass


def settings_path(env: Mapping[str, str] | None = None) -> Path:
    env = os.environ if env is None else env
    if sys.platform == "win32" and env.get("APPDATA"):
        base = Path(env["APPDATA"])
    else:
        base = (
            Path(env["XDG_CONFIG_HOME"]) if env.get("XDG_CONFIG_HOME") else Path.home() / ".config"
        )
    return base / "pluginspector" / "settings.yaml"


def load_settings(path: Path | None = None) -> dict[str, Any]:
    path = path or settings_path()
    try:
        doc = load_yaml(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise SettingsError(f"cannot read your settings in {path}") from exc
    if doc is None:
        return {}
    if not isinstance(doc, dict):
        raise SettingsError(f"{path} is not a list of settings")
    for key, value in doc.items():
        if key not in KEYS:
            raise SettingsError(f"{path}: {key!r} is not a setting ({', '.join(KEYS)})")
        if not isinstance(value, KEYS[key][1]):
            raise SettingsError(f"{path}: {key} has the wrong kind of value")
    return doc


def save_settings(settings: dict[str, Any], path: Path | None = None) -> Path:
    path = path or settings_path()
    kept = {k: settings[k] for k in KEYS if settings.get(k)}
    path.parent.mkdir(parents=True, exist_ok=True)
    text = _HEAD + (yaml.safe_dump(kept, sort_keys=False) if kept else "")
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def as_defaults(settings: dict[str, Any]) -> dict[str, Any]:
    """For click's ``default_map``."""
    return {KEYS[k][0]: v for k, v in settings.items()}


def as_options(settings: dict[str, Any]) -> str:
    """The same settings as a person would type them."""
    out = []
    for key, value in settings.items():
        if value is True:
            out.append(f"--{key}")
        elif value:
            out.append(f"--{key} {value}")
    return " ".join(out)
