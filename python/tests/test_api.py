"""The public Python API: ``from pluginspector import scan``."""

from pathlib import Path

import pytest

import pluginspector as ps
from pluginspector import Report, ScanOptions, scan
from pluginspector.models import Platform

FIX = Path(__file__).resolve().parent / "fixtures"


def test_scan_function_is_public() -> None:
    r = scan(str(FIX / "plugins" / "claude-basic"), platforms=["claude"])
    assert isinstance(r, Report)
    assert r.plugins[0].plugin.targets == {Platform.CLAUDE}
    import pluginspector.engine  # noqa: F401  (importing the engine must not shadow scan)

    assert ps.scan is scan


def test_platform_enum_and_options_accepted() -> None:
    r = scan(
        str(FIX / "plugins" / "claude-basic"),
        platforms=[Platform.BOB],
        options=ScanOptions(max_plugins=5),
    )
    assert r.plugins[0].plugin.targets == {Platform.BOB}


def test_unknown_platform_raises() -> None:
    with pytest.raises(ValueError, match="vim"):
        scan(str(FIX / "plugins" / "claude-basic"), platforms=["vim"])
