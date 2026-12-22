"""Clone git targets with flags that stop a repository from running code.

This is the only module that starts a subprocess, and the only program it runs is ``git``.
"""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from pluginspector.ingest.errors import IngestError
from pluginspector.models import Provenance

GIT_SAFE_CONFIG: tuple[str, ...] = (
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "protocol.file.allow=never",
    "protocol.ext.allow=never",
    "credential.helper=",
    "submodule.recurse=false",
    "filter.lfs.smudge=",
    "filter.lfs.process=",
    "filter.lfs.required=false",
    "uploadpack.allowFilter=false",
)

GIT_SAFE_ENV: dict[str, str] = {
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_LFS_SKIP_SMUDGE": "1",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
}

Runner = Callable[..., subprocess.CompletedProcess[str]]

_SSH = re.compile(r"^git@[A-Za-z0-9.-]+:[A-Za-z0-9._~/-]+$")
_REF = re.compile(r"^[A-Za-z0-9._/+-]+$")
_SHA = re.compile(r"^[0-9a-f]{40}$")


def parse_git_spec(spec: str) -> tuple[str, str | None]:
    """Split ``url#ref`` and accept only ``https://`` and ``git@host:path`` URLs."""
    url, _, ref = spec.partition("#")
    ok = False
    if url.startswith("https://") and not any(c.isspace() for c in url):
        ok = bool(urlsplit(url).hostname)
    elif _SSH.match(url):
        ok = True
    if not ok:
        raise IngestError(f"unsupported git URL: {url!r}")
    if ref and (ref.startswith("-") or not _REF.match(ref)):
        raise IngestError(f"unsupported git ref: {ref!r}")
    return url, ref or None


def _env() -> dict[str, str]:
    env = {"PATH": os.environ.get("PATH", "")}
    if "SYSTEMROOT" in os.environ:  # git on Windows needs it
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    return {**env, **GIT_SAFE_ENV}


def _git(runner: Runner, *args: str) -> subprocess.CompletedProcess[str]:
    argv = ["git", *[x for c in GIT_SAFE_CONFIG for x in ("-c", c)], *args]
    try:
        return runner(argv, env=_env(), check=True, capture_output=True, text=True, timeout=300)
    except subprocess.CalledProcessError as exc:
        raise IngestError(f"git {args[0]} failed: {(exc.stderr or '').strip()[:500]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise IngestError(f"git {args[0]} timed out") from exc
    except FileNotFoundError as exc:
        raise IngestError("git is not installed") from exc


def clone(url: str, ref: str | None, dest: Path, runner: Runner = subprocess.run) -> Provenance:
    is_sha = ref is not None and _SHA.match(ref) is not None
    args = ["clone", "--depth", "1", "--no-recurse-submodules", "--no-tags", "--single-branch"]
    if ref and not is_sha:
        args += ["--branch", ref]
    _git(runner, *args, "--", url, str(dest))
    if ref and is_sha:
        _git(runner, "-C", str(dest), "fetch", "--depth", "1", "origin", ref)
        _git(runner, "-C", str(dest), "checkout", "--detach", ref)
    sha = _git(runner, "-C", str(dest), "rev-parse", "HEAD").stdout.strip()
    return Provenance(source=url, kind="git", ref=ref, sha=sha, fetched_at=datetime.now(UTC))
