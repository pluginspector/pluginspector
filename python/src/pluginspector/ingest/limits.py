"""Resource limits applied while ingesting untrusted targets."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class IngestLimits:
    max_total_bytes: int = 100 * 1024 * 1024
    max_files: int = 10_000
    max_file_bytes: int = 5 * 1024 * 1024
    max_compression_ratio: int = 100
    max_depth: int = 32
