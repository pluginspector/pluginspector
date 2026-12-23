"""PyInstaller entry point: the frozen binary runs the same click CLI as the wheel."""

import multiprocessing

from pluginspector.cli import main

if __name__ == "__main__":
    # --jobs starts worker processes: a frozen binary must handle being one.
    multiprocessing.freeze_support()
    main()
