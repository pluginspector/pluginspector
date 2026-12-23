"""Coverage-guided fuzzing of one parser with atheris (Linux CI; see .github/workflows/fuzz.yml).

Usage (from python/):
    uv run --with 'atheris>=3.1' python tests/fuzz/atheris_main.py TARGET [SEED_DIR] [-flags]

TARGET is one of the keys of ``targets.TARGETS``. A crash (any exception a target does not
declare) stops the run and writes the input to ``crash-<hash>``.
"""

from __future__ import annotations

import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

NAMES = ("jsonc", "yaml", "toml_command", "frontmatter", "hooks", "mcp", "manifest", "zip", "tar")


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] not in NAMES:
        print(
            "usage: atheris_main.py TARGET [libFuzzer args]; TARGET in " + ", ".join(NAMES),
            file=sys.stderr,
        )
        return 2
    import atheris  # only on the fuzzing runner

    # Instrument the parsers as they are first imported, so the fuzzer sees coverage.
    with atheris.instrument_imports(include=["pluginspector", "fuzz"]):
        from fuzz.targets import TARGETS
    atheris.Setup([argv[0], *argv[2:]], TARGETS[argv[1]])
    atheris.Fuzz()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
