//! Default thresholds, rule penalties and cache pricing multipliers.
//!
//! Every numeric knob used by the rules, scoring and cost model lives here so
//! that behaviour is documented in one place and easy to audit.

use crate::model::CacheModel;

/// Rule `P-01`: rule files without `paths:`/`globs:` larger than 2 KiB.
pub const P01_RULE_MIN_BYTES: u64 = 2 * 1024;
/// Penalty points for P-01.
pub const P01_PENALTY: u32 = 5;

/// Rule `P-02`: instruction files larger than 25 KiB.
pub const P02_INSTRUCTION_MAX_BYTES: u64 = 25 * 1024;
/// Penalty points for P-02.
pub const P02_PENALTY: u32 = 8;

/// Rule `P-03`: Codex silently truncates AGENTS.md beyond 32,768 bytes.
pub const P03_CODEX_TRUNCATION_BYTES: u64 = 32 * 1024;
/// Penalty points for P-03 (Critical).
pub const P03_PENALTY: u32 = 20;

/// Rule `P-04`: unbounded / risky hook stdout.
pub const P04_PENALTY: u32 = 5;

/// Rule `P-05`: MCP server token threshold.
pub const P05_MCP_SERVER_TOKENS: usize = 10_000;
/// Target MCP server budget used to estimate savings.
pub const P05_MCP_SERVER_TARGET_TOKENS: usize = 5_000;
/// Rule `P-05`: MCP share of always-on prefix (percent) that triggers a Warn.
pub const P05_MCP_SHARE_PERCENT: usize = 50;
/// Penalty points for a Critical P-05 (single oversized server).
pub const P05_PENALTY_CRITICAL: u32 = 15;
/// Penalty points for a Warn P-05 (aggregate share too high).
pub const P05_PENALTY_WARN: u32 = 8;

/// Rule `P-06`: dynamic timestamp / UUID / session id in always-on instructions.
pub const P06_PENALTY: u32 = 15;

/// Rule `P-07`: bloated `MEMORY.md`.
pub const P07_MEMORY_MAX_BYTES: u64 = 8 * 1024;
/// Above this size `MEMORY.md` is a Warn instead of Info.
pub const P07_MEMORY_WARN_BYTES: u64 = 16 * 1024;
/// Penalty points when P-07 is Info.
pub const P07_PENALTY_INFO: u32 = 1;
/// Penalty points when P-07 is Warn.
pub const P07_PENALTY_WARN: u32 = 3;

/// Rule `P-08`: cross-agent duplicate content.
pub const P08_PENALTY: u32 = 3;

/// Rule `P-09`: broken symlink.
pub const P09_PENALTY: u32 = 2;

/// Rule `P-10`: skill frontmatter `description` token threshold.
pub const P10_SKILL_DESCRIPTION_TOKENS: usize = 500;
/// Penalty points for P-10.
pub const P10_PENALTY: u32 = 2;

/// Fixed-prefix size allowance before bloat penalties apply.
pub const FIXED_PREFIX_FREE_TOKENS: usize = 8_000;
/// Points deducted per 1,000 tokens above the allowance.
pub const FIXED_PREFIX_PENALTY_PER_1K: u32 = 1;
/// Maximum fixed-prefix bloat penalty.
pub const FIXED_PREFIX_PENALTY_CAP: u32 = 25;

/// Default number of top burning assets reported.
pub const TOP_N_ASSETS: usize = 10;

/// Default per-server MCP probe timeout in milliseconds (5 seconds).
pub const MCP_PROBE_TIMEOUT_MS: u64 = 5_000;

/// Conservative static MCP estimate: fixed baseline per configured server.
pub const MCP_STATIC_BASE_TOKENS: usize = 800;
/// Conservative static MCP estimate: tokens per metadata character.
pub const MCP_STATIC_TOKENS_PER_CHAR: usize = 6;
/// Upper bound applied to a single static MCP estimate.
pub const MCP_STATIC_MAX_TOKENS: usize = 50_000;

/// Session-log backfill: fixed baseline per observed server.
pub const MCP_SESSION_LOG_BASE_TOKENS: usize = 1_200;
/// Session-log backfill: conservative tokens attributed per observed tool name.
pub const MCP_SESSION_LOG_PER_TOOL_TOKENS: usize = 350;
/// Hard cap on session log files inspected.
pub const SESSION_LOG_MAX_FILES: usize = 64;
/// Hard cap on bytes read from a single session log file.
pub const SESSION_LOG_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Hard cap on total bytes read across session logs.
pub const SESSION_LOG_MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024;

/// Cache pricing multipliers.
pub const CACHE_HIT_MULTIPLIER: f64 = 0.05;
/// Cache write / miss multiplier.
pub const CACHE_WRITE_MULTIPLIER: f64 = 1.25;

/// All configurable thresholds and pricing for a run.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    /// Rule threshold values.
    pub thresholds: Thresholds,
    /// Cache pricing multipliers.
    pub cache_pricing: CachePricing,
    /// Number of top burning assets to include.
    pub top_n_assets: usize,
    /// Per-server MCP probe timeout in milliseconds.
    pub mcp_probe_timeout_ms: u64,
}

/// Threshold bundle for rules and scoring.
#[derive(Debug, Clone, PartialEq)]
pub struct Thresholds {
    pub p01_rule_min_bytes: u64,
    pub p02_instruction_max_bytes: u64,
    pub p03_codex_truncation_bytes: u64,
    pub p05_mcp_server_tokens: usize,
    pub p05_mcp_server_target_tokens: usize,
    pub p05_mcp_share_percent: usize,
    pub p07_memory_max_bytes: u64,
    pub p07_memory_warn_bytes: u64,
    pub p10_skill_description_tokens: usize,
    pub fixed_prefix_free_tokens: usize,
    pub fixed_prefix_penalty_per_1k: u32,
    pub fixed_prefix_penalty_cap: u32,
}

/// Cache pricing multipliers.
#[derive(Debug, Clone, PartialEq)]
pub struct CachePricing {
    pub hit_multiplier: f64,
    pub write_multiplier: f64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            p01_rule_min_bytes: P01_RULE_MIN_BYTES,
            p02_instruction_max_bytes: P02_INSTRUCTION_MAX_BYTES,
            p03_codex_truncation_bytes: P03_CODEX_TRUNCATION_BYTES,
            p05_mcp_server_tokens: P05_MCP_SERVER_TOKENS,
            p05_mcp_server_target_tokens: P05_MCP_SERVER_TARGET_TOKENS,
            p05_mcp_share_percent: P05_MCP_SHARE_PERCENT,
            p07_memory_max_bytes: P07_MEMORY_MAX_BYTES,
            p07_memory_warn_bytes: P07_MEMORY_WARN_BYTES,
            p10_skill_description_tokens: P10_SKILL_DESCRIPTION_TOKENS,
            fixed_prefix_free_tokens: FIXED_PREFIX_FREE_TOKENS,
            fixed_prefix_penalty_per_1k: FIXED_PREFIX_PENALTY_PER_1K,
            fixed_prefix_penalty_cap: FIXED_PREFIX_PENALTY_CAP,
        }
    }
}

impl Default for CachePricing {
    fn default() -> Self {
        Self {
            hit_multiplier: CACHE_HIT_MULTIPLIER,
            write_multiplier: CACHE_WRITE_MULTIPLIER,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            thresholds: Thresholds::default(),
            cache_pricing: CachePricing::default(),
            top_n_assets: TOP_N_ASSETS,
            mcp_probe_timeout_ms: MCP_PROBE_TIMEOUT_MS,
        }
    }
}

impl Config {
    /// Build the cache model summary note.
    pub fn cache_model(&self) -> CacheModel {
        CacheModel {
            hit_multiplier: self.cache_pricing.hit_multiplier,
            write_multiplier: self.cache_pricing.write_multiplier,
            note: format!(
                "cache hit = {}x base input, cache write/miss = {}x base input; a cache miss costs ~{}x a hit",
                self.cache_pricing.hit_multiplier,
                self.cache_pricing.write_multiplier,
                (self.cache_pricing.write_multiplier / self.cache_pricing.hit_multiplier).round()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_thresholds_match_spec() {
        let cfg = Config::default();
        assert_eq!(cfg.thresholds.p01_rule_min_bytes, 2048);
        assert_eq!(cfg.thresholds.p03_codex_truncation_bytes, 32_768);
        assert_eq!(cfg.thresholds.p05_mcp_server_tokens, 10_000);
        assert_eq!(cfg.thresholds.p05_mcp_share_percent, 50);
        assert_eq!(cfg.thresholds.p07_memory_max_bytes, 8192);
        assert_eq!(cfg.thresholds.p10_skill_description_tokens, 500);
    }

    #[test]
    fn cache_pricing_matches_spec() {
        let cfg = Config::default();
        assert!((cfg.cache_pricing.hit_multiplier - 0.05).abs() < f64::EPSILON);
        assert!((cfg.cache_pricing.write_multiplier - 1.25).abs() < f64::EPSILON);
        let model = cfg.cache_model();
        assert!((model.hit_multiplier - 0.05).abs() < f64::EPSILON);
        assert!((model.write_multiplier - 1.25).abs() < f64::EPSILON);
        assert!(model.note.contains("25x"));
    }
}
