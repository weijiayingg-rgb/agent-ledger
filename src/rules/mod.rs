//! Rule runner and catalog for static rules `P-01`..`P-10`.
//!
//! All rules are pure, deterministic and require zero LLM calls. Findings are
//! sorted by severity (desc), estimated saving tokens (desc), then rule id
//! (asc), with deterministic tie-breakers.

pub mod checks;
pub mod score;

use crate::config::Config;
use crate::model::{Asset, CacheSafety, Finding, Severity};
use crate::tokenizer::Tokenizer;
use serde::Serialize;

/// Static metadata describing a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RuleMeta {
    /// Rule id (`P-01`..`P-10`).
    pub id: &'static str,
    /// Short title.
    pub title: &'static str,
    /// Default/representative severity.
    pub default_severity: Severity,
    /// Cache-safety tag applied to findings of this rule.
    pub cache_safety: CacheSafety,
    /// Representative penalty points.
    pub penalty: u32,
    /// Description of what the rule detects.
    pub description: &'static str,
}

/// The ten static rules in stable order.
pub const RULE_CATALOG: [RuleMeta; 10] = [
    RuleMeta {
        id: "P-01",
        title: "Rule file missing paths:/globs: frontmatter",
        default_severity: Severity::Warn,
        cache_safety: CacheSafety::SafeAnytime,
        penalty: crate::config::P01_PENALTY,
        description: "Rule file larger than 2 KiB without paths:/globs: frontmatter is loaded on every turn.",
    },
    RuleMeta {
        id: "P-02",
        title: "Instruction file exceeds 25 KiB",
        default_severity: Severity::Warn,
        cache_safety: CacheSafety::SafeAnytime,
        penalty: crate::config::P02_PENALTY,
        description: "Always-on instruction file (CLAUDE.md / AGENTS.md) larger than 25 KiB bloats the fixed prefix.",
    },
    RuleMeta {
        id: "P-03",
        title: "Codex AGENTS.md exceeds 32 KiB silent truncation limit",
        default_severity: Severity::Critical,
        cache_safety: CacheSafety::SafeAnytime,
        penalty: crate::config::P03_PENALTY,
        description: "Codex silently truncates AGENTS.md beyond 32,768 bytes.",
    },
    RuleMeta {
        id: "P-04",
        title: "Hook emits risky or unbounded stdout",
        default_severity: Severity::Warn,
        cache_safety: CacheSafety::SafeAnytime,
        penalty: crate::config::P04_PENALTY,
        description: "Hook script uses commands such as curl, cat, git diff or find without bounding output.",
    },
    RuleMeta {
        id: "P-05",
        title: "MCP server cost too high",
        default_severity: Severity::Critical,
        cache_safety: CacheSafety::SessionBoundaryOnly,
        penalty: crate::config::P05_PENALTY_CRITICAL,
        description: "Single MCP server above 10,000 tokens, or MCP total above 50% of the always-on prefix.",
    },
    RuleMeta {
        id: "P-06",
        title: "Dynamic timestamp/UUID/session ID in always-on instructions",
        default_severity: Severity::Critical,
        cache_safety: CacheSafety::SafeAnytime,
        penalty: crate::config::P06_PENALTY,
        description: "Dynamic placeholders change the prefix every run and invalidate the prompt cache.",
    },
    RuleMeta {
        id: "P-07",
        title: "Bloated MEMORY.md",
        default_severity: Severity::Info,
        cache_safety: CacheSafety::SafeAnytime,
        penalty: crate::config::P07_PENALTY_INFO,
        description: "MEMORY.md larger than 8 KiB (Warn above 16 KiB).",
    },
    RuleMeta {
        id: "P-08",
        title: "Cross-agent duplicate content",
        default_severity: Severity::Warn,
        cache_safety: CacheSafety::SafeAnytime,
        penalty: crate::config::P08_PENALTY,
        description: "Identical regular-file content exists under two or more agents.",
    },
    RuleMeta {
        id: "P-09",
        title: "Broken symlink",
        default_severity: Severity::Warn,
        cache_safety: CacheSafety::SafeAnytime,
        penalty: crate::config::P09_PENALTY,
        description: "Symlink target does not exist; the asset may be silently skipped.",
    },
    RuleMeta {
        id: "P-10",
        title: "Skill description exceeds 500 tokens",
        default_severity: Severity::Info,
        cache_safety: CacheSafety::SafeAnytime,
        penalty: crate::config::P10_PENALTY,
        description: "SKILL.md frontmatter description larger than 500 tokens.",
    },
];

/// Evaluate all rules against the scanned/tokenized assets.
///
/// `total_always_on_tokens` is the sum of `est_tokens` for enabled always-on
/// assets (including MCP servers).
pub fn run_rules(
    assets: &[Asset],
    total_always_on_tokens: usize,
    config: &Config,
    tokenizer: &dyn Tokenizer,
) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();

    for asset in assets {
        if let Some(finding) = checks::check_p01(asset, config) {
            findings.push(finding);
        }
        if let Some(finding) = checks::check_p02(asset, config) {
            findings.push(finding);
        }
        if let Some(finding) = checks::check_p03(asset, config) {
            findings.push(finding);
        }
        if let Some(finding) = checks::check_p04(asset, config) {
            findings.push(finding);
        }
        if let Some(finding) = checks::check_p06(asset, config) {
            findings.push(finding);
        }
        if let Some(finding) = checks::check_p07(asset, config) {
            findings.push(finding);
        }
        if let Some(finding) = checks::check_p09(asset, config) {
            findings.push(finding);
        }
        if let Some(finding) = checks::check_p10(asset, tokenizer, config) {
            findings.push(finding);
        }
    }

    findings.extend(checks::check_p05(assets, total_always_on_tokens, config));
    findings.extend(checks::check_p08(assets, config));

    sort_findings(&mut findings);
    findings
}

/// Deterministic finding ordering: severity desc, est_saving_tokens desc,
/// rule_id asc, then stable tie-breakers.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.est_saving_tokens.cmp(&a.est_saving_tokens))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.target_path.cmp(&b.target_path))
            .then_with(|| a.asset_id.cmp(&b.asset_id))
            .then_with(|| a.message.cmp(&b.message))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_has_all_ten_rules_in_order() {
        assert_eq!(RULE_CATALOG.len(), 10);
        for (index, meta) in RULE_CATALOG.iter().enumerate() {
            assert_eq!(meta.id, format!("P-{:02}", index + 1));
            assert!(!meta.description.is_empty());
        }
    }

    #[test]
    fn p05_catalog_tag_is_session_boundary_only() {
        let meta = RULE_CATALOG.iter().find(|meta| meta.id == "P-05").unwrap();
        assert_eq!(meta.cache_safety, CacheSafety::SessionBoundaryOnly);
    }
}
