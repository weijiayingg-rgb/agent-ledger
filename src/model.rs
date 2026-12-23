//! Core immutable data models shared across pipeline stages.
//!
//! All stages exchange the typed structs declared here so that reports are
//! deterministic and versioned (`schema_version = "0.1"`).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Version of the JSON report schema.
pub const SCHEMA_VERSION: &str = "0.1";

/// Agent identifiers used throughout the pipeline.
pub const AGENT_CLAUDE_CODE: &str = "claude_code";
pub const AGENT_CODEX: &str = "codex";
pub const AGENT_ANTIGRAVITY: &str = "antigravity";
pub const AGENT_CURSOR: &str = "cursor";

/// Asset category codes `A-01` .. `A-10`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AssetType {
    /// `A-01` — always-on instruction file (CLAUDE.md / AGENTS.md / .cursorrules).
    #[serde(rename = "A-01")]
    Instruction,
    /// `A-02` — rule file (.claude/rules/*.md, .cursor/rules/*).
    #[serde(rename = "A-02")]
    Rule,
    /// `A-03` — MCP server definition (one asset per configured server).
    #[serde(rename = "A-03")]
    McpServer,
    /// `A-04` — skill (SKILL.md).
    #[serde(rename = "A-04")]
    Skill,
    /// `A-05` — memory file (MEMORY.md and other memory notes).
    #[serde(rename = "A-05")]
    Memory,
    /// `A-06` — hook script or hook command.
    #[serde(rename = "A-06")]
    Hook,
    /// `A-07` — output style file.
    #[serde(rename = "A-07")]
    OutputStyle,
    /// `A-08` — settings/config file.
    #[serde(rename = "A-08")]
    Config,
    /// `A-09` — subagent definition.
    #[serde(rename = "A-09")]
    Agent,
    /// `A-10` — slash command / prompt file.
    #[serde(rename = "A-10")]
    Command,
}

impl AssetType {
    /// All asset types in code order.
    pub const ALL: [AssetType; 10] = [
        AssetType::Instruction,
        AssetType::Rule,
        AssetType::McpServer,
        AssetType::Skill,
        AssetType::Memory,
        AssetType::Hook,
        AssetType::OutputStyle,
        AssetType::Config,
        AssetType::Agent,
        AssetType::Command,
    ];

    /// Stable code such as `"A-01"`.
    pub fn code(self) -> &'static str {
        match self {
            AssetType::Instruction => "A-01",
            AssetType::Rule => "A-02",
            AssetType::McpServer => "A-03",
            AssetType::Skill => "A-04",
            AssetType::Memory => "A-05",
            AssetType::Hook => "A-06",
            AssetType::OutputStyle => "A-07",
            AssetType::Config => "A-08",
            AssetType::Agent => "A-09",
            AssetType::Command => "A-10",
        }
    }

    /// Human-readable label.
    pub fn label(self) -> &'static str {
        match self {
            AssetType::Instruction => "instruction",
            AssetType::Rule => "rule",
            AssetType::McpServer => "mcp_server",
            AssetType::Skill => "skill",
            AssetType::Memory => "memory",
            AssetType::Hook => "hook",
            AssetType::OutputStyle => "output_style",
            AssetType::Config => "config",
            AssetType::Agent => "agent",
            AssetType::Command => "command",
        }
    }
}

/// How an asset enters the model context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadMode {
    /// Loaded into the fixed prefix on every turn (counts toward always-on tokens).
    AlwaysOn,
    /// Loaded only when explicitly referenced or matched.
    OnDemand,
    /// Triggered by an event (hooks) rather than part of the prompt prefix.
    EventDriven,
    /// Configuration only; never tokenized as prompt content.
    ConfigOnly,
}

impl LoadMode {
    /// Whether assets in this load mode contribute to the always-on fixed prefix.
    pub fn contributes_to_prefix(self) -> bool {
        matches!(self, LoadMode::AlwaysOn)
    }
}

/// How the file at `path` was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// Regular file.
    Regular,
    /// Symlink resolving to an existing target.
    Symlink,
    /// Symlink whose target does not exist.
    BrokenSymlink,
}

/// Provenance of an asset's token estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenSource {
    /// Local deterministic tokenizer (`cl100k_base` or `char_approx`).
    Tokenizer,
    /// Conservative static estimate from MCP server configuration metadata.
    StaticEst,
    /// Best-effort read-only backfill from local session logs.
    SessionLog,
    /// Opt-in live `initialize` + `tools/list` probe.
    McpProbe,
    /// Not estimated (config-only assets, broken symlinks).
    None,
}

/// Finding severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warn,
    Critical,
}

impl Severity {
    /// Uppercase label for terminal rendering.
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Warn => "WARN",
            Severity::Critical => "CRITICAL",
        }
    }
}

/// Whether a remediation can be applied at any time or only at a session boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheSafety {
    /// Changing the asset does not require special cache handling.
    SafeAnytime,
    /// Change only at a session boundary; toggling mid-session invalidates the prompt cache.
    SessionBoundaryOnly,
}

impl CacheSafety {
    /// Snake-case label used in reports.
    pub fn label(self) -> &'static str {
        match self {
            CacheSafety::SafeAnytime => "safe_anytime",
            CacheSafety::SessionBoundaryOnly => "session_boundary_only",
        }
    }
}

/// Configuration of a single MCP server extracted from an agent config file.
///
/// Environment variable *values* are stored only to pass through to an opt-in
/// probe; they are never serialized into reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpServerConfig {
    /// Server name as declared in config.
    pub name: String,
    /// Executable for a stdio server.
    pub command: Option<String>,
    /// Arguments for a stdio server.
    pub args: Vec<String>,
    /// URL for an HTTP server (localhost only is probed).
    pub url: Option<String>,
    /// Extra environment variables for a stdio server (never rendered).
    pub env: BTreeMap<String, String>,
    /// Config file that declared the server.
    pub config_path: PathBuf,
}

impl McpServerConfig {
    /// Number of metadata characters used by the conservative static estimate.
    ///
    /// Deliberately excludes env values so secrets never influence output and
    /// are never rendered.
    pub fn static_metadata_chars(&self) -> usize {
        let mut total = self.name.chars().count();
        if let Some(cmd) = &self.command {
            total += cmd.chars().count();
        }
        if let Some(url) = &self.url {
            total += url.chars().count();
        }
        for arg in &self.args {
            total += arg.chars().count();
        }
        for key in self.env.keys() {
            total += key.chars().count();
        }
        total
    }

    /// Whether this server is configured for stdio transport.
    pub fn is_stdio(&self) -> bool {
        self.command.is_some()
    }
}

/// A discovered agent asset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Asset {
    /// Stable deterministic identifier derived from agent/type/path/name.
    pub id: String,
    /// Agent id (`claude_code`, `codex`, `antigravity`, `cursor`).
    pub agent: String,
    /// Asset category `A-01`..`A-10`.
    pub asset_type: AssetType,
    /// Human-readable asset name (e.g. `CLAUDE.md`, MCP server name).
    pub name: String,
    /// Absolute path to the file backing the asset (raw; redacted at render time).
    pub path: PathBuf,
    /// How the asset is loaded into context.
    pub load_mode: LoadMode,
    /// Whether the asset is enabled.
    pub enabled: bool,
    /// How the file was found (regular, symlink, broken symlink).
    pub source: SourceKind,
    /// File size in bytes (`0` for broken symlinks).
    pub size_bytes: u64,
    /// Lowercase hex SHA-256 of readable regular/symlink file bytes.
    pub sha256: Option<String>,
    /// Last modification time as RFC 3339 when available.
    pub mtime: Option<String>,
    /// Estimated tokens for this asset's relevant content.
    pub est_tokens: usize,
    /// Provenance of `est_tokens`.
    pub token_source: TokenSource,
    /// Name of the estimator/tokenizer that produced `est_tokens`.
    pub tokenizer_name: String,
    /// `true` for estimates (always true except live MCP probes).
    pub estimated: bool,
    /// `true` when identical content also exists under another agent.
    pub duplicate: bool,
    /// Text content used for tokenization and rule checks (never serialized).
    #[serde(skip)]
    pub content: Option<String>,
    /// MCP server configuration for `A-03` assets (never serialized).
    #[serde(skip)]
    pub mcp: Option<McpServerConfig>,
}

impl Asset {
    /// Compute a stable deterministic asset id.
    pub fn make_id(
        agent: &str,
        asset_type: AssetType,
        path: &std::path::Path,
        name: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(agent.as_bytes());
        hasher.update(b"|");
        hasher.update(asset_type.code().as_bytes());
        hasher.update(b"|");
        hasher.update(path.to_string_lossy().as_bytes());
        hasher.update(b"|");
        hasher.update(name.as_bytes());
        let digest = hasher.finalize();
        let hex: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
        format!("{}-{}-{}", agent, asset_type.code(), hex)
    }

    /// Whether this asset contributes to the always-on fixed prefix.
    pub fn is_always_on(&self) -> bool {
        self.load_mode.contributes_to_prefix() && self.enabled && self.est_tokens > 0
    }

    /// Whether this asset's content was actually read and tokenized.
    pub fn has_content(&self) -> bool {
        self.content.is_some()
    }
}

/// A deterministic audit finding produced by one of `P-01`..`P-10`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Rule id such as `"P-03"`.
    pub rule_id: String,
    /// Short rule title.
    pub title: String,
    /// Finding severity.
    pub severity: Severity,
    /// Cache-safety tag for the remediation.
    pub cache_safety: CacheSafety,
    /// Estimated tokens saved if remediated.
    pub est_saving_tokens: usize,
    /// Points deducted from the health score.
    pub penalty_points: u32,
    /// Path the finding targets.
    pub target_path: PathBuf,
    /// Related asset id when the finding is asset-scoped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
    /// Explanation of the defect.
    pub message: String,
    /// Copyable remediation suggestion.
    pub remediation: String,
}

/// One itemized score deduction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deduction {
    /// Rule id or `"fixed_prefix"`.
    pub rule_id: String,
    /// Points deducted.
    pub points: u32,
    /// Human-readable reason.
    pub reason: String,
}

/// Deterministic health score result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreBreakdown {
    /// Final score in `[0, 100]`.
    pub score: u32,
    /// Letter grade `A`..`F`.
    pub grade: String,
    /// Sum of all deduction points.
    pub total_penalty: u32,
    /// Always-on fixed-prefix tokens considered for the bloat penalty.
    pub fixed_prefix_tokens: usize,
    /// Itemized deductions.
    pub deductions: Vec<Deduction>,
}

/// Cache pricing multipliers shown in cost summaries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheModel {
    /// Cache hit multiplier relative to base input price (`0.05`).
    pub hit_multiplier: f64,
    /// Cache write / miss multiplier relative to base input price (`1.25`).
    pub write_multiplier: f64,
    /// Human-readable note.
    pub note: String,
}

/// Per-agent summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSummary {
    /// Number of assets attributed to the agent.
    pub assets: usize,
    /// Always-on fixed-prefix tokens from this agent.
    pub always_on_tokens: usize,
    /// Tokens across all tokenized assets (including on-demand).
    pub total_tokens: usize,
}

/// Per-asset-type summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeSummary {
    /// Human-readable type label.
    pub label: String,
    /// Number of assets of this type.
    pub assets: usize,
    /// Always-on fixed-prefix tokens of this type.
    pub always_on_tokens: usize,
    /// Tokens across all assets of this type (including on-demand).
    pub total_tokens: usize,
}

/// An entry in the Top-N burning assets list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopAsset {
    /// Asset id.
    pub id: String,
    /// Agent id.
    pub agent: String,
    /// Asset type.
    pub asset_type: AssetType,
    /// Asset name.
    pub name: String,
    /// Asset path.
    pub path: PathBuf,
    /// Load mode.
    pub load_mode: LoadMode,
    /// Estimated tokens.
    pub est_tokens: usize,
    /// Token estimate provenance.
    pub token_source: TokenSource,
}

/// MCP attribution summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpSummary {
    /// Number of configured MCP servers.
    pub server_count: usize,
    /// Total MCP tokens (always-on).
    pub total_tokens: usize,
    /// Share of the always-on fixed prefix occupied by MCP servers (percent).
    pub fixed_prefix_share_percent: f64,
}

/// Report summary shared by JSON and renderers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    /// Total discovered assets.
    pub total_assets: usize,
    /// Number of always-on assets with tokens.
    pub always_on_assets: usize,
    /// Total always-on fixed-prefix tokens.
    pub total_always_on_tokens: usize,
    /// Tokens across all tokenized assets (including on-demand).
    pub total_assets_tokens: usize,
    /// Breakdown by agent.
    pub by_agent: BTreeMap<String, AgentSummary>,
    /// Breakdown by asset type code (`A-01`..`A-10`).
    pub by_asset_type: BTreeMap<String, TypeSummary>,
    /// Top burners sorted by `est_tokens` descending.
    pub top_assets: Vec<TopAsset>,
    /// Cache pricing reference multipliers.
    pub cache_model: CacheModel,
    /// MCP attribution summary.
    pub mcp: McpSummary,
    /// Count of Critical findings.
    pub critical_count: usize,
    /// Count of Warn findings.
    pub warn_count: usize,
    /// Count of Info findings.
    pub info_count: usize,
    /// Number of assets flagged as cross-agent duplicates.
    pub duplicate_assets: usize,
    /// Whether any agent scan was partial.
    pub partial: bool,
    /// Agents whose scans were partial.
    pub partial_agents: Vec<String>,
    /// Name of the default tokenizer used for content assets.
    pub tokenizer_name: String,
    /// Total potential token savings across findings.
    pub potential_saving_tokens: usize,
}

/// Non-fatal scan warning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanWarning {
    /// Agent whose scan produced the warning.
    pub agent: String,
    /// Related path when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    /// Machine-friendly warning kind.
    pub kind: String,
    /// Human-readable message.
    pub message: String,
}

/// Output of a single agent adapter scan.
#[derive(Debug, Clone, Default)]
pub struct ScanOutput {
    /// Assets discovered by the adapter.
    pub assets: Vec<Asset>,
    /// Non-fatal warnings.
    pub warnings: Vec<ScanWarning>,
    /// Whether the scan was partial due to warnings/errors.
    pub partial: bool,
    /// Agents whose scans were partial (populated by the orchestrator).
    pub partial_agents: Vec<String>,
}

/// Complete versioned report emitted by `ledger doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// Schema version (`"0.1"`).
    pub schema_version: String,
    /// RFC 3339 generation timestamp.
    pub generated_at: String,
    /// Command that produced this report.
    pub command: String,
    /// Summary statistics.
    pub summary: Summary,
    /// Discovered assets.
    pub assets: Vec<Asset>,
    /// Deterministic findings.
    pub findings: Vec<Finding>,
    /// Health score breakdown.
    pub score: ScoreBreakdown,
    /// Non-fatal warnings.
    pub warnings: Vec<ScanWarning>,
}
