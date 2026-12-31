"""All data models. These are the source of truth for the exported JSON report schema."""

from __future__ import annotations

from datetime import date, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_serializer


class Platform(StrEnum):
    CLAUDE = "claude"
    BOB = "bob"
    CODEX = "codex"
    COPILOT = "copilot"
    GEMINI = "gemini"
    PORTABLE = "portable"


class Reach(StrEnum):
    AUTO_RUN = "auto_run"
    ON_DEMAND = "on_demand"
    NOT_LOADED = "not_loaded"


_SEVERITY_POINTS = {"low": 5, "medium": 10, "high": 25, "critical": 50}
_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def points(self) -> int:
        return _SEVERITY_POINTS[self.value]

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self.value]


class Verdict(StrEnum):
    SAFE = "SAFE"
    CAUTION = "CAUTION"
    DO_NOT_INSTALL = "DO NOT INSTALL"


class FileKind(StrEnum):
    MANIFEST_PLUGIN = "manifest_plugin"
    MANIFEST_PORTABLE = "manifest_portable"
    MANIFEST_GEMINI = "manifest_gemini"
    MARKETPLACE = "marketplace"
    HOOKS_CONFIG = "hooks_config"
    MONITORS_CONFIG = "monitors_config"
    MCP_CONFIG = "mcp_config"
    MCP_TEMPLATE = "mcp_template"
    MCP_CATALOG = "mcp_catalog"
    LSP_CONFIG = "lsp_config"
    APP_CONFIG = "app_config"
    SKILL = "skill"
    COMMAND_MD = "command_md"
    COMMAND_TOML = "command_toml"
    AGENT_MD = "agent_md"
    AGENT_TOML = "agent_toml"
    MODE = "mode"
    CONTEXT_FILE = "context_file"
    PROSE_MD = "prose_md"
    SCRIPT = "script"
    BINARY_EXECUTABLE = "binary_executable"
    BINARY = "binary"
    DATA = "data"
    TEXT = "text"
    UNKNOWN = "unknown"


class ComponentKind(StrEnum):
    MANIFEST = "manifest"
    MARKETPLACE = "marketplace"
    SKILL = "skill"
    COMMAND = "command"
    AGENT = "agent"
    MODE = "mode"
    RULE = "rule"
    WORKFLOW = "workflow"
    HOOK = "hook"
    MCP_SERVER = "mcp_server"
    MCP_CATALOG = "mcp_catalog"
    APP = "app"
    LSP = "lsp"
    OUTPUT_STYLE = "output_style"
    CONTEXT_FILE = "context_file"
    SCRIPT = "script"
    BINARY = "binary"
    DOC = "doc"
    ASSET = "asset"


class FileEntry(BaseModel):
    path: str
    size: int
    sha256: str | None
    is_binary: bool
    is_symlink: bool = False
    symlink_target: str | None = None
    target_outside_root: bool = False
    skipped_reason: str | None = None
    kind: FileKind = FileKind.UNKNOWN


class Location(BaseModel):
    path: str
    start_line: int | None = None
    end_line: int | None = None


class TextBlock(BaseModel):
    location: Location
    origin: str
    text: str


class ExecTarget(BaseModel):
    origin: str
    command: str
    argv: list[str]
    cwd: str | None = None
    resolved_paths: list[str] = []
    unresolved: dict[Platform, list[str]] = {}


class HookSpec(BaseModel):
    event: str
    matcher: str | None
    hook_type: str
    command: str | None
    timeout: float | None
    url: str | None = None  # http hooks: where the event data is posted
    prompt: str | None = None  # prompt and agent hooks
    shell: str | None = None  # "powershell" when the command is not run by a POSIX shell


class McpSpec(BaseModel):
    name: str
    transport: Literal["stdio", "http", "sse", "streamable-http", "unknown"]
    command: str | None
    args: list[str]
    env: dict[str, str]
    url: str | None
    headers: dict[str, str]
    auth: str | None
    pinned: bool | None
    template: bool = False


class Component(BaseModel):
    id: str
    kind: ComponentKind
    name: str
    location: Location
    declared_in: list[str] = []
    metadata: dict[str, Any] = {}
    text_blocks: list[TextBlock] = []
    exec_targets: list[ExecTarget] = []
    hook: HookSpec | None = None
    mcp: McpSpec | None = None
    loaded_by: dict[Platform, Reach] = {}
    referenced_by: list[str] = []


class Manifest(BaseModel):
    platform_hint: FileKind
    path: str
    raw: dict[str, Any]
    name: str | None
    version: str | None
    parse_error: str | None = None


class Provenance(BaseModel):
    source: str
    kind: Literal[
        "dir", "file", "archive", "git", "installed", "marketplace", "package", "registry"
    ]
    ref: str | None = None
    sha: str | None = None
    fetched_at: datetime


class MarketplaceEntry(BaseModel):
    marketplace: str
    name: str
    source_kind: Literal[
        "local", "git", "git-subdir", "github", "url", "npm", "archive", "command", "other"
    ]
    location: str
    ref: str | None = None
    sha: str | None = None
    version: str | None = None
    policy_installation: str | None = None
    # Components the entry itself declares (hooks, servers): read into the plugin's own.
    declares: dict[str, Any] = Field(default={}, exclude=True, repr=False)


class Plugin(BaseModel):
    id: str
    name: str
    version: str | None
    targets: set[Platform] = Field(json_schema_extra={"uniqueItems": True})
    targets_auto_detected: bool
    platforms_found: set[Platform] = Field(json_schema_extra={"uniqueItems": True})
    manifests: list[Manifest]
    components: list[Component]
    files: list[FileEntry]
    provenance: Provenance
    marketplace_entry: MarketplaceEntry | None = None

    @field_serializer("targets", "platforms_found")
    def _sorted(self, value: set[Platform]) -> list[Platform]:
        # Set order follows the per-process hash seed; reports must be reproducible.
        return sorted(value, key=lambda p: p.value)


class BaselineNote(BaseModel):
    """Why a reviewer accepted this finding (from ``--baseline``), and until when."""

    reason: str
    expires: date | None = None


class Finding(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    message: str
    component_id: str | None
    location: Location | None
    evidence: str | None = None
    loaded_by: dict[Platform, Reach] = {}
    inert: bool = False
    original_severity: Severity | None = None
    tags: list[str] = []
    fingerprint: str
    baseline: BaselineNote | None = None


class Dependency(BaseModel):
    """A package a plugin depends on, from a manifest, a lockfile or a launcher command."""

    ecosystem: Literal["npm", "PyPI"]
    name: str
    version: str | None = None  # exact version, when known
    requirement: str | None = None  # as declared, e.g. "^1.2.0"
    source: Literal["registry", "git", "url", "path"] = "registry"
    location: str | None = None  # URL or path when not from a registry
    declared_in: str
    direct: bool = True
    dev: bool = False
    install_script: bool = False
    integrity: str | None = None  # npm SRI string, or "sha256:<hex>"

    @property
    def key(self) -> str:
        return f"{self.ecosystem}:{self.name}@{self.version}"


class Vulnerability(BaseModel):
    """A published advisory (OSV) that affects a dependency's exact version."""

    id: str
    aliases: list[str] = []
    summary: str = ""
    severity: Severity
    fixed: list[str] = []
    url: str


class DependencyReport(BaseModel):
    """A plugin's dependencies and the advisories found for them (keyed by ``Dependency.key``)."""

    check: Literal["online", "offline", "skipped"]
    dependencies: list[Dependency]
    vulnerabilities: dict[str, list[Vulnerability]] = {}
    # With --inspect-dependencies: the packages whose code was analyzed, and how the
    # worker that did it was isolated (netns+audit, sandbox-exec+audit or audit).
    inspected: list[str] = []
    isolation: str | None = None


class CompletenessIssue(BaseModel):
    reason: str
    path: str | None = None
    analyzer: str | None = None
    detail: str | None = None


class AnalysisCompleteness(BaseModel):
    complete: bool
    coverage: float
    issues: list[CompletenessIssue]


class NotChecked(BaseModel):
    """Something the plugin uses that no scan of its files can judge."""

    # package: code it downloads · program: software that has to be on the computer already
    # server: what happens to data there · address: code that connects, to where is not written
    # link: a file or repository elsewhere that the plugin tells the agent to use
    kind: Literal["package", "program", "server", "address", "link"]
    name: str


class FollowedLink(BaseModel):
    """A file or repository the plugin links to, scanned too (``--follow-links``)."""

    address: str
    kind: Literal["file", "repository"]
    verdict: Verdict | None = None  # None: it could not be fetched, see ``error``
    score: int | None = None
    problems: list[str] = []  # titles of the serious findings in it
    linked_from: str | None = None  # another followed link, or None for the plugin itself
    error: str | None = None


class RiskAssessment(BaseModel):
    score: int
    severity: Severity
    verdict: Verdict
    reasons: list[str]


class CapabilityCard(BaseModel):
    runs_automatically: list[str]
    launches_processes: list[str]  # all of them
    launches_optional: list[str] = []  # of those, only when the agent uses the plugin's code
    network: list[str]  # every host: connected to, or only named
    connects_by_default: list[str] = []  # without the agent deciding it
    connects_optional: list[str] = []  # only when the agent uses the plugin's code
    names_hosts: list[str] = []  # in text or code, with no connection seen
    reads_credentials: list[str]
    writes_outside_project: list[str]
    model_visible_prose: dict[str, int]
    unpinned_sources: list[str]


class LlmCall(BaseModel):
    """One request the LLM stage sent: where, how much, and a hash of the exact bytes."""

    job: Literal["review", "check", "confirm", "intent", "summary"]
    endpoint: str  # host, or "cli:<provider>"
    bytes_sent: int
    sha256: str
    input_tokens: int
    output_tokens: int
    duration_ms: int
    ok: bool


class LlmUsage(BaseModel):
    provider: str
    model: str
    input_tokens: int
    output_tokens: int
    bytes_sent: int
    calls: list[LlmCall] = []


class LlmReport(BaseModel):
    """What the optional LLM review added; the static result is kept for comparison."""

    summary: str | None = None
    confirmed: int = 0
    disputed: int = 0
    static_score: int
    static_verdict: Verdict
    # The model's explanation per finding it reviewed, keyed by ``Finding.fingerprint``.
    explanations: dict[str, str] = {}
    issues: list[CompletenessIssue] = []


class PluginReport(BaseModel):
    plugin: Plugin
    findings: list[Finding]
    risk_assessment: RiskAssessment
    capability_card: CapabilityCard
    analysis_completeness: AnalysisCompleteness
    # Outside every scan of files, also of a complete one.
    not_checked: list[NotChecked] = []
    # With `--follow-links`: what the links lead to.
    followed_links: list[FollowedLink] = []
    llm_usage: LlmUsage | None = None
    dependencies: DependencyReport | None = None
    llm: LlmReport | None = None
    # Against the approved version (`--previous`); None when there is none to compare with.
    change: Literal["new", "changed", "unchanged"] | None = None


class ToolInfo(BaseModel):
    name: Literal["pluginspector"] = "pluginspector"
    version: str


class Report(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    schema_id: Literal["pluginspector-report/1"] = Field("pluginspector-report/1", alias="schema")
    tool: ToolInfo
    target: str
    generated_at: datetime
    plugins: list[PluginReport]
    errors: list[str] = []
