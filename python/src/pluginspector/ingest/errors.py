"""Ingest errors."""


class IngestError(Exception):
    """The target could not be ingested."""


class NoPluginFound(IngestError):
    """The target was ingested but contains no plugin."""
