/**
 * Types for PluginSpector's JSON report (schema "pluginspector-report/1").
 * Generated from shared/schema/pluginspector-report.schema.json by scripts/generate.mjs.
 * Do not edit: run `npm run generate -w @pluginspector/report-types`.
 */

/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "Severity".
 */
export type Severity = "low" | "medium" | "high" | "critical";
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "Reach".
 */
export type Reach = "auto_run" | "on_demand" | "not_loaded";
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "Verdict".
 */
export type Verdict = "SAFE" | "CAUTION" | "DO NOT INSTALL";
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "ComponentKind".
 */
export type ComponentKind =
  | "manifest"
  | "marketplace"
  | "skill"
  | "command"
  | "agent"
  | "mode"
  | "rule"
  | "workflow"
  | "hook"
  | "mcp_server"
  | "mcp_catalog"
  | "app"
  | "lsp"
  | "output_style"
  | "context_file"
  | "script"
  | "binary"
  | "doc"
  | "asset";
export type FileKind =
  | "manifest_plugin"
  | "manifest_portable"
  | "manifest_gemini"
  | "marketplace"
  | "hooks_config"
  | "monitors_config"
  | "mcp_config"
  | "mcp_template"
  | "mcp_catalog"
  | "lsp_config"
  | "app_config"
  | "skill"
  | "command_md"
  | "command_toml"
  | "agent_md"
  | "agent_toml"
  | "mode"
  | "context_file"
  | "prose_md"
  | "script"
  | "binary_executable"
  | "binary"
  | "data"
  | "text"
  | "unknown";
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "FileKind".
 */
export type FileKind1 =
  | "manifest_plugin"
  | "manifest_portable"
  | "manifest_gemini"
  | "marketplace"
  | "hooks_config"
  | "monitors_config"
  | "mcp_config"
  | "mcp_template"
  | "mcp_catalog"
  | "lsp_config"
  | "app_config"
  | "skill"
  | "command_md"
  | "command_toml"
  | "agent_md"
  | "agent_toml"
  | "mode"
  | "context_file"
  | "prose_md"
  | "script"
  | "binary_executable"
  | "binary"
  | "data"
  | "text"
  | "unknown";
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "Platform".
 */
export type Platform = "claude" | "bob" | "codex" | "copilot" | "gemini" | "portable";

export interface Report {
  errors?: string[];
  generated_at: string;
  plugins: PluginReport[];
  schema?: "pluginspector-report/1";
  target: string;
  tool: ToolInfo;
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "PluginReport".
 */
export interface PluginReport {
  analysis_completeness: AnalysisCompleteness;
  capability_card: CapabilityCard;
  change?: ("new" | "changed" | "unchanged") | null;
  dependencies?: DependencyReport | null;
  findings: Finding[];
  followed_links?: FollowedLink[];
  llm?: LlmReport | null;
  llm_usage?: LlmUsage | null;
  not_checked?: NotChecked[];
  plugin: Plugin;
  risk_assessment: RiskAssessment;
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "AnalysisCompleteness".
 */
export interface AnalysisCompleteness {
  complete: boolean;
  coverage: number;
  issues: CompletenessIssue[];
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "CompletenessIssue".
 */
export interface CompletenessIssue {
  analyzer?: string | null;
  detail?: string | null;
  path?: string | null;
  reason: string;
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "CapabilityCard".
 */
export interface CapabilityCard {
  connects_by_default?: string[];
  connects_optional?: string[];
  launches_optional?: string[];
  launches_processes: string[];
  model_visible_prose: {
    [k: string]: number;
  };
  names_hosts?: string[];
  network: string[];
  reads_credentials: string[];
  runs_automatically: string[];
  unpinned_sources: string[];
  writes_outside_project: string[];
}
/**
 * A plugin's dependencies and the advisories found for them (keyed by ``Dependency.key``).
 *
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "DependencyReport".
 */
export interface DependencyReport {
  check: "online" | "offline" | "skipped";
  dependencies: Dependency[];
  inspected?: string[];
  isolation?: string | null;
  vulnerabilities?: {
    [k: string]: Vulnerability[];
  };
}
/**
 * A package a plugin depends on, from a manifest, a lockfile or a launcher command.
 *
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "Dependency".
 */
export interface Dependency {
  declared_in: string;
  dev?: boolean;
  direct?: boolean;
  ecosystem: "npm" | "PyPI";
  install_script?: boolean;
  integrity?: string | null;
  location?: string | null;
  name: string;
  requirement?: string | null;
  source?: "registry" | "git" | "url" | "path";
  version?: string | null;
}
/**
 * A published advisory (OSV) that affects a dependency's exact version.
 *
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "Vulnerability".
 */
export interface Vulnerability {
  aliases?: string[];
  fixed?: string[];
  id: string;
  severity: Severity;
  summary?: string;
  url: string;
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "Finding".
 */
export interface Finding {
  baseline?: BaselineNote | null;
  component_id: string | null;
  confidence: number;
  evidence?: string | null;
  fingerprint: string;
  inert?: boolean;
  loaded_by?: {
    [k: string]: Reach;
  };
  location: Location | null;
  message: string;
  original_severity?: Severity | null;
  rule_id: string;
  severity: Severity;
  tags?: string[];
}
/**
 * Why a reviewer accepted this finding (from ``--baseline``), and until when.
 *
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "BaselineNote".
 */
export interface BaselineNote {
  expires?: string | null;
  reason: string;
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "Location".
 */
export interface Location {
  end_line?: number | null;
  path: string;
  start_line?: number | null;
}
/**
 * A file or repository the plugin links to, scanned too (``--follow-links``).
 *
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "FollowedLink".
 */
export interface FollowedLink {
  address: string;
  error?: string | null;
  kind: "file" | "repository";
  linked_from?: string | null;
  problems?: string[];
  score?: number | null;
  verdict?: Verdict | null;
}
/**
 * What the optional LLM review added; the static result is kept for comparison.
 *
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "LlmReport".
 */
export interface LlmReport {
  confirmed?: number;
  disputed?: number;
  explanations?: {
    [k: string]: string;
  };
  issues?: CompletenessIssue[];
  static_score: number;
  static_verdict: Verdict;
  summary?: string | null;
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "LlmUsage".
 */
export interface LlmUsage {
  bytes_sent: number;
  calls?: LlmCall[];
  input_tokens: number;
  model: string;
  output_tokens: number;
  provider: string;
}
/**
 * One request the LLM stage sent: where, how much, and a hash of the exact bytes.
 *
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "LlmCall".
 */
export interface LlmCall {
  bytes_sent: number;
  duration_ms: number;
  endpoint: string;
  input_tokens: number;
  job: "review" | "check" | "confirm" | "intent" | "summary";
  ok: boolean;
  output_tokens: number;
  sha256: string;
}
/**
 * Something the plugin uses that no scan of its files can judge.
 *
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "NotChecked".
 */
export interface NotChecked {
  kind: "package" | "program" | "server" | "address" | "link";
  name: string;
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "Plugin".
 */
export interface Plugin {
  components: Component[];
  files: FileEntry[];
  id: string;
  manifests: Manifest[];
  marketplace_entry?: MarketplaceEntry | null;
  name: string;
  platforms_found: Platform[];
  provenance: Provenance;
  targets: Platform[];
  targets_auto_detected: boolean;
  version: string | null;
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "Component".
 */
export interface Component {
  declared_in?: string[];
  exec_targets?: ExecTarget[];
  hook?: HookSpec | null;
  id: string;
  kind: ComponentKind;
  loaded_by?: {
    [k: string]: Reach;
  };
  location: Location;
  mcp?: McpSpec | null;
  metadata?: {
    [k: string]: unknown;
  };
  name: string;
  referenced_by?: string[];
  text_blocks?: TextBlock[];
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "ExecTarget".
 */
export interface ExecTarget {
  argv: string[];
  command: string;
  cwd?: string | null;
  origin: string;
  resolved_paths?: string[];
  unresolved?: {
    [k: string]: string[];
  };
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "HookSpec".
 */
export interface HookSpec {
  command: string | null;
  event: string;
  hook_type: string;
  matcher: string | null;
  prompt?: string | null;
  shell?: string | null;
  timeout: number | null;
  url?: string | null;
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "McpSpec".
 */
export interface McpSpec {
  args: string[];
  auth: string | null;
  command: string | null;
  env: {
    [k: string]: string;
  };
  headers: {
    [k: string]: string;
  };
  name: string;
  pinned: boolean | null;
  template?: boolean;
  transport: "stdio" | "http" | "sse" | "streamable-http" | "unknown";
  url: string | null;
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "TextBlock".
 */
export interface TextBlock {
  location: Location;
  origin: string;
  text: string;
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "FileEntry".
 */
export interface FileEntry {
  is_binary: boolean;
  is_symlink?: boolean;
  kind?: FileKind;
  path: string;
  sha256: string | null;
  size: number;
  skipped_reason?: string | null;
  symlink_target?: string | null;
  target_outside_root?: boolean;
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "Manifest".
 */
export interface Manifest {
  name: string | null;
  parse_error?: string | null;
  path: string;
  platform_hint: FileKind1;
  raw: {
    [k: string]: unknown;
  };
  version: string | null;
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "MarketplaceEntry".
 */
export interface MarketplaceEntry {
  location: string;
  marketplace: string;
  name: string;
  policy_installation?: string | null;
  ref?: string | null;
  sha?: string | null;
  source_kind:
    "local" | "git" | "git-subdir" | "github" | "url" | "npm" | "archive" | "command" | "other";
  version?: string | null;
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "Provenance".
 */
export interface Provenance {
  fetched_at: string;
  kind: "dir" | "file" | "archive" | "git" | "installed" | "marketplace" | "package" | "registry";
  ref?: string | null;
  sha?: string | null;
  source: string;
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "RiskAssessment".
 */
export interface RiskAssessment {
  reasons: string[];
  score: number;
  severity: Severity;
  verdict: Verdict;
}
/**
 * This interface was referenced by `Report`'s JSON-Schema
 * via the `definition` "ToolInfo".
 */
export interface ToolInfo {
  name?: "pluginspector";
  version: string;
}
