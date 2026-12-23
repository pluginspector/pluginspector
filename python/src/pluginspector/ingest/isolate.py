"""The dependency inspect worker: unpack and analyze dependency packages in a locked-down process.

The parent downloads the archives (the only network step) and starts one worker. Before it
reads any archive, the worker installs an audit hook that refuses sockets, child processes
and native library loading, and on Linux moves into its own network namespace when allowed.
On macOS the parent also wraps it in ``sandbox-exec``. Nothing from a package is ever run.
"""

from __future__ import annotations

import dataclasses
import json
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, TextIO

from pluginspector._paths import shared_dir
from pluginspector.ingest.errors import IngestError
from pluginspector.ingest.limits import IngestLimits

WORKER_COMMAND = "_inspect-worker"
TIMEOUT_SECONDS = 300
SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")
_BLOCKED = (
    "socket.",
    "subprocess.Popen",
    "os.system",
    "os.exec",
    "os.posix_spawn",
    "os.spawn",
    "os.fork",
    "os.forkpty",
    "os.startfile",
    "ctypes.dlopen",
    "webbrowser.open",
)
_ENV_KEEP = ("PATH", "SYSTEMROOT", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL")
_ENV_PREFIX = "PLUGINSPECTOR_SIGNATURES_DIR"


class Blocked(PermissionError):
    """Raised by the worker's audit hook for anything outside reading and writing files."""


def worker_argv() -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable, WORKER_COMMAND]
    return [sys.executable, "-I", "-m", "pluginspector", WORKER_COMMAND]


def _sandboxed(argv: list[str], workdir: Path) -> list[str]:
    profile = shared_dir() / "sandbox" / "macos.sb"
    return [
        str(SANDBOX_EXEC),
        "-f",
        str(profile),
        "-D",
        f"WORK={workdir.resolve()}",
        "-D",
        f"TMP={Path(tempfile.gettempdir()).resolve()}",
        *argv,
    ]


def run_worker(request: dict[str, Any], workdir: Path) -> dict[str, Any]:
    """Run one worker on ``request``; raise ``IngestError`` if it fails or times out."""
    env = {k: v for k, v in os.environ.items() if k in _ENV_KEEP or k.startswith(_ENV_PREFIX)}
    argv = worker_argv()
    attempts: list[tuple[list[str], str | None]] = [(argv, None)]
    if sys.platform == "darwin" and SANDBOX_EXEC.is_file():
        attempts.insert(0, (_sandboxed(argv, workdir), "sandbox-exec"))
    error = "no attempt made"
    for cmd, sandbox in attempts:
        body = json.dumps({**request, "sandbox": sandbox})
        try:
            proc = subprocess.run(  # noqa: S603 - our own interpreter, fixed arguments
                cmd,
                input=body,
                capture_output=True,
                text=True,
                timeout=TIMEOUT_SECONDS,
                env=env,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            error = str(exc)
            continue
        if proc.returncode == 0:
            try:
                out: dict[str, Any] = json.loads(proc.stdout)
                return out
            except ValueError as exc:
                error = f"worker wrote invalid output: {exc}"
                continue
        # sandbox-exec cannot nest inside another sandbox: fall back to the audit hook alone.
        error = (proc.stderr.strip().splitlines() or [f"exit {proc.returncode}"])[-1][:300]
    raise IngestError(f"dependency inspect worker failed: {error}")


def install_guards(sandbox: str | None) -> str:
    """Lock this process down; return how (``netns+audit``, ``sandbox-exec+audit``, ``audit``)."""
    netns = False
    if sys.platform.startswith("linux") and hasattr(os, "unshare"):
        try:
            os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
            netns = True
        except OSError:
            netns = False

    def hook(event: str, _args: tuple[Any, ...]) -> None:
        if event.startswith(_BLOCKED):
            raise Blocked(f"blocked in the inspect worker: {event}")

    sys.addaudithook(hook)
    if netns:
        return "netns+audit"
    return "sandbox-exec+audit" if sandbox == "sandbox-exec" else "audit"


def _probe(kind: str) -> str:
    try:
        if kind == "socket":
            socket.create_connection(("127.0.0.1", 9), timeout=1).close()
        elif kind == "subprocess":
            subprocess.run(["true"], check=False)  # noqa: S607 - the probe expects to be refused
        else:
            return "unknown"
    except Blocked:
        return "blocked"
    except OSError:
        return "failed"
    return "open"


def inspect_package(entry: dict[str, str], limits: IngestLimits) -> dict[str, Any]:
    """Unpack one archive and run the code, secrets and signature analyzers on it."""
    from pluginspector.analyzers.base import Analyzer
    from pluginspector.analyzers.code import CodeAnalyzer
    from pluginspector.analyzers.context import AnalysisContext
    from pluginspector.analyzers.runner import run_analyzers
    from pluginspector.analyzers.secrets import SecretsAnalyzer
    from pluginspector.analyzers.signatures import SignaturesAnalyzer
    from pluginspector.engine import _reader
    from pluginspector.ingest.errors import NoPluginFound
    from pluginspector.ingest.local import walk_tree
    from pluginspector.ingest.packages import unpack
    from pluginspector.ingest.target import IngestedTarget
    from pluginspector.ir.build import build_plugin
    from pluginspector.models import CompletenessIssue, Finding, Platform, Provenance
    from pluginspector.reach.profiles import load_profiles
    from pluginspector.rules.registry import load_rules

    def failed(detail: str) -> dict[str, Any]:
        issue = CompletenessIssue(
            reason="inspect_failed", path=entry["key"], analyzer="inspect", detail=detail[:300]
        )
        return {"findings": [], "issues": [issue.model_dump(mode="json")]}

    dest = Path(entry["dest"])
    try:
        issues = unpack(Path(entry["archive"]), dest, limits)
    except (IngestError, OSError) as exc:
        return failed(str(exc))
    walked = walk_tree(dest, limits, ())
    prov = Provenance(source=entry["key"], kind="package", fetched_at=_now())
    target = IngestedTarget(root=dest, provenance=prov, files=walked.files, issues=walked.issues)
    profiles = load_profiles()
    try:
        plugin, build_issues = build_plugin(target, profiles, {Platform.PORTABLE}, limits)
    except NoPluginFound:
        plugin, build_issues = None, []
    findings: list[Finding] = []
    ctx_issues: list[CompletenessIssue] = []
    if plugin is not None:
        ctx = AnalysisContext(
            root=dest,
            rules=load_rules(),
            profiles=profiles,
            read_text=_reader(dest, limits.max_file_bytes),
        )
        analyzers: list[Analyzer] = [CodeAnalyzer(), SecretsAnalyzer(), SignaturesAnalyzer()]
        findings, analyzer_issues = run_analyzers(plugin, analyzers, ctx)
        ctx_issues = [*analyzer_issues, *ctx.issues]
    all_issues = [*issues, *walked.issues, *build_issues, *ctx_issues]
    return {
        "findings": [f.model_dump(mode="json") for f in findings],
        "issues": [i.model_dump(mode="json") for i in all_issues],
    }


def _now() -> Any:
    from datetime import UTC, datetime

    return datetime.now(UTC)


def worker_main(stdin: TextIO, stdout: TextIO) -> None:
    """The ``_inspect-worker`` command: JSON request on stdin, JSON result on stdout."""
    request = json.loads(stdin.read())
    # Import everything the work needs before the guards go up.
    import pluginspector.analyzers.code  # noqa: F401
    import pluginspector.analyzers.secrets  # noqa: F401
    import pluginspector.analyzers.signatures  # noqa: F401
    import pluginspector.engine  # noqa: F401
    import pluginspector.ingest.packages  # noqa: F401
    import pluginspector.ir.build  # noqa: F401

    isolation = install_guards(request.get("sandbox"))
    out: dict[str, Any] = {"isolation": isolation}
    if "probe" in request:
        out["probe"] = _probe(str(request["probe"]))
    else:
        limits = IngestLimits(**(request.get("limits") or {}))
        out["results"] = {
            p["key"]: inspect_package(p, limits) for p in request.get("packages") or []
        }
    stdout.write(json.dumps(out))
    stdout.flush()


def limits_payload(limits: IngestLimits) -> dict[str, Any]:
    return dataclasses.asdict(limits)
