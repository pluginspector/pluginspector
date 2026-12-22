"""PyInstaller entry point: the frozen binary runs the same click CLI as the wheel."""

from pluginspector.cli import main

if __name__ == "__main__":
    main()
