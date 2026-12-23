"""PluginSpector: a security scanner for AI agent plugins."""

__version__ = "0.4.0"

from pluginspector.api import scan  # noqa: E402
from pluginspector.engine import ScanOptions  # noqa: E402
from pluginspector.models import Report  # noqa: E402

__all__ = ["Report", "ScanOptions", "__version__", "scan"]
