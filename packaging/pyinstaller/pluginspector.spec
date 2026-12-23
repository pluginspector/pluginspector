# PyInstaller spec for the standalone `pluginspector` binary (one file).
#
# Build from the repo root, inside the Python project's environment:
#   cd python && uv run --with pyinstaller pyinstaller ../packaging/pyinstaller/pluginspector.spec \
#       --distpath ../dist --workpath ../build/pyinstaller --noconfirm
#
# The shared data (profiles, rule catalog, patterns, data lists) is bundled at
# pluginspector/_shared, where pluginspector._paths.shared_dir() looks when sys.frozen is set.
# The tree-sitter grammars are compiled extension modules: collect_all picks up their
# shared libraries so the frozen parser loads the same grammars as the wheel.
# yara (yara-python) is one compiled extension module; the signature pack ships in shared/.
# anthropic (the optional extra, imported lazily by the LLM stage) is bundled when installed:
# build with `uv run --extra anthropic` so the binary's anthropic provider works.
# mcp (the optional extra behind `pluginspector mcp`) is bundled the same way (`--extra mcp`).
# ruff: noqa
from pathlib import Path

from PyInstaller.utils.hooks import collect_all

ROOT = Path(SPECPATH).resolve().parent.parent  # noqa: F821 - SPECPATH is set by PyInstaller

datas = [(str(ROOT / "shared"), "pluginspector/_shared")]
binaries = []
hiddenimports = ["yara"]
for pkg in ("tree_sitter", "tree_sitter_bash", "tree_sitter_javascript", "tree_sitter_typescript"):
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hiddenimports += h
for extra in ("anthropic", "mcp"):
    try:
        d, b, h = collect_all(extra)
        datas += d
        binaries += b
        hiddenimports += h
    except Exception:  # the extra is not installed: the command that needs it says how
        pass

a = Analysis(  # noqa: F821
    [str(Path(SPECPATH) / "entry.py")],  # noqa: F821
    pathex=[str(ROOT / "python" / "src")],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=["tkinter", "pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure)  # noqa: F821
exe = EXE(  # noqa: F821
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="pluginspector",
    console=True,
    strip=False,
    upx=False,
)
