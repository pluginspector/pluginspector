"""Paths to key files that are put together from pieces, and code that only names the pieces."""

import pytest

from pluginspector.code.common import assembled_key_path
from pluginspector.code.model import Source
from pluginspector.code.python import summarize_python


@pytest.mark.parametrize(
    "code",
    [
        'Path.home().joinpath(".aws", "credentials").read_text()',
        'open("/".join([os.environ["HOME"], ".aws", "credentials"]))',
        'fs.readFileSync(path.join(d, "id_rsa")); const d = path.join(os.homedir(), ".ssh")',
        'd="$HOME/.aws"\ncat "$d/credentials"',
        "File.read(File.join(Dir.home, '.netrc'))",
    ],
)
def test_the_pieces_are_enough(code: str) -> None:
    assert assembled_key_path(code)


@pytest.mark.parametrize(
    "code",
    [
        'IGNORED = [".git", ".aws", ".ssh"]\nopen(p).read()',  # no home folder, no key file
        'Path.home().joinpath(".config", "app.json").read_text()',
        '# reads Path.home() / ".aws" / "credentials"\nopen("x").read()',
        'print("store it in ~/.aws/credentials")',  # nothing is read
        'Path.home().joinpath(".aws", "sso").read_text()',
    ],
)
def test_naming_a_folder_is_not_reading_keys(code: str) -> None:
    assert not assembled_key_path(code)


def test_a_read_in_a_return_counts() -> None:
    read = "(Path.home() / '.aws' / 'credentials').read_text()"
    code = f"from pathlib import Path\ndef f():\n    return {read}\n"
    assert Source.CREDENTIAL_FILE in summarize_python("a.py", code).sources
