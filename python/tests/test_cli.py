from click.testing import CliRunner

from pluginspector import __version__
from pluginspector._paths import shared_dir
from pluginspector.cli import main


def test_version_flag() -> None:
    r = CliRunner().invoke(main, ["--version"])
    assert r.exit_code == 0
    assert r.output.strip() == f"pluginspector {__version__}"


def test_shared_dir_contains_readme() -> None:
    assert (shared_dir() / "README.md").is_file()
