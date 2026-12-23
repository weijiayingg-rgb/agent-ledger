//! Report assembly, summary aggregation and redaction.

pub mod card_svg;
pub mod html;
pub mod json;
pub mod terminal;

use crate::attribution::attribute_content_tokens;
use crate::config::Config;
use crate::mcp::attribute_mcp;
use crate::model::{
    AgentSummary, Asset, AssetType, Finding, McpSummary, Report, ScanWarning, ScoreBreakdown,
    Severity, Summary, TopAsset, TypeSummary, SCHEMA_VERSION,
};
use crate::rules::run_rules;
use crate::rules::score::compute_score;
use crate::scan::{scan_all, ScanContext};
use crate::security::{normalize_separators, redact_path};
use crate::tokenizer::Tokenizer;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Complete analysis result before report redaction/rendering.
#[derive(Debug, Clone)]
pub struct Analysis {
    /// Assets after token and MCP attribution.
    pub assets: Vec<Asset>,
    /// Total always-on fixed-prefix tokens.
    pub total_always_on_tokens: usize,
    /// Deterministic findings.
    pub findings: Vec<Finding>,
    /// Health score breakdown.
    pub score: ScoreBreakdown,
    /// Aggregated summary.
    pub summary: Summary,
    /// Non-fatal warnings (scan + MCP probe).
    pub warnings: Vec<ScanWarning>,
}

/// Run the full read-only pipeline: scan -> tokenize -> MCP attribute ->
/// rules -> score -> summary.
pub fn analyze(
    ctx: &ScanContext,
    probe_mcp: bool,
    tokenizer: &dyn Tokenizer,
    config: &Config,
) -> Result<Analysis, String> {
    let mut scan_output = scan_all(ctx)?;
    let mut assets = scan_output.assets;
    let mut warnings = scan_output.warnings;

    attribute_content_tokens(&mut assets, tokenizer);
    let mcp_warnings = attribute_mcp(
        &mut assets,
        &ctx.home,
        probe_mcp,
        config.mcp_probe_timeout_ms,
        tokenizer,
    );
    warnings.extend(mcp_warnings);
    warnings.sort_by(|a, b| {
        a.agent
            .cmp(&b.agent)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.message.cmp(&b.message))
    });

    let total_always_on_tokens: usize = assets
        .iter()
        .filter(|asset| asset.is_always_on())
        .map(|asset| asset.est_tokens)
        .sum();
    let total_assets_tokens: usize = assets.iter().map(|asset| asset.est_tokens).sum();

    let findings = run_rules(&assets, total_always_on_tokens, config, tokenizer);
    let score = compute_score(&findings, total_always_on_tokens, config);
    let summary = build_summary(
        &assets,
        &findings,
        total_always_on_tokens,
        total_assets_tokens,
        config,
        &scan_output.partial_agents,
        tokenizer.name(),
    );

    scan_output.partial = !scan_output.partial_agents.is_empty();
    Ok(Analysis {
        assets,
        total_always_on_tokens,
        findings,
        score,
        summary,
        warnings,
    })
}

/// Build a versioned report from an analysis result.
pub fn build_report(command: &str, analysis: Analysis, generated_at: String) -> Report {
    Report {
        schema_version: SCHEMA_VERSION.to_string(),
        generated_at,
        command: command.to_string(),
        summary: analysis.summary,
        assets: analysis.assets,
        findings: analysis.findings,
        score: analysis.score,
        warnings: analysis.warnings,
    }
}

/// Current UTC timestamp in RFC 3339 with second precision.
pub fn now_rfc3339() -> String {
    use chrono::{SecondsFormat, Utc};
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[allow(clippy::too_many_arguments)]
fn build_summary(
    assets: &[Asset],
    findings: &[Finding],
    total_always_on_tokens: usize,
    total_assets_tokens: usize,
    config: &Config,
    partial_agents: &[String],
    tokenizer_name: &str,
) -> Summary {
    let mut by_agent: BTreeMap<String, AgentSummary> = BTreeMap::new();
    let mut by_asset_type: BTreeMap<String, TypeSummary> = BTreeMap::new();
    let mut mcp_total = 0usize;
    let mut mcp_server_count = 0usize;

    for asset in assets {
        let always_on_tokens = if asset.is_always_on() {
            asset.est_tokens
        } else {
            0
        };
        let agent_entry = by_agent.entry(asset.agent.clone()).or_insert(AgentSummary {
            assets: 0,
            always_on_tokens: 0,
            total_tokens: 0,
        });
        agent_entry.assets += 1;
        agent_entry.always_on_tokens += always_on_tokens;
        agent_entry.total_tokens += asset.est_tokens;

        let type_entry = by_asset_type
            .entry(asset.asset_type.code().to_string())
            .or_insert(TypeSummary {
                label: asset.asset_type.label().to_string(),
                assets: 0,
                always_on_tokens: 0,
                total_tokens: 0,
            });
        type_entry.assets += 1;
        type_entry.always_on_tokens += always_on_tokens;
        type_entry.total_tokens += asset.est_tokens;

        if asset.asset_type == AssetType::McpServer {
            mcp_server_count += 1;
            if asset.enabled {
                mcp_total += asset.est_tokens;
            }
        }
    }

    let mut ranked: Vec<&Asset> = assets.iter().filter(|asset| asset.est_tokens > 0).collect();
    ranked.sort_by(|a, b| {
        b.est_tokens
            .cmp(&a.est_tokens)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });
    let top_assets: Vec<TopAsset> = ranked
        .into_iter()
        .take(config.top_n_assets)
        .map(|asset| TopAsset {
            id: asset.id.clone(),
            agent: asset.agent.clone(),
            asset_type: asset.asset_type,
            name: asset.name.clone(),
            path: asset.path.clone(),
            load_mode: asset.load_mode,
            est_tokens: asset.est_tokens,
            token_source: asset.token_source,
        })
        .collect();

    let mcp_share = if total_always_on_tokens > 0 {
        ((mcp_total as f64 * 100.0 / total_always_on_tokens as f64) * 100.0).round() / 100.0
    } else {
        0.0
    };

    let mut critical_count = 0usize;
    let mut warn_count = 0usize;
    let mut info_count = 0usize;
    let mut potential_saving_tokens = 0usize;
    for finding in findings {
        match finding.severity {
            Severity::Critical => critical_count += 1,
            Severity::Warn => warn_count += 1,
            Severity::Info => info_count += 1,
        }
        potential_saving_tokens = potential_saving_tokens.saturating_add(finding.est_saving_tokens);
    }

    Summary {
        total_assets: assets.len(),
        always_on_assets: assets.iter().filter(|asset| asset.is_always_on()).count(),
        total_always_on_tokens,
        total_assets_tokens,
        by_agent,
        by_asset_type,
        top_assets,
        cache_model: config.cache_model(),
        mcp: McpSummary {
            server_count: mcp_server_count,
            total_tokens: mcp_total,
            fixed_prefix_share_percent: mcp_share,
        },
        critical_count,
        warn_count,
        info_count,
        duplicate_assets: assets.iter().filter(|asset| asset.duplicate).count(),
        partial: !partial_agents.is_empty(),
        partial_agents: partial_agents.to_vec(),
        tokenizer_name: tokenizer_name.to_string(),
        potential_saving_tokens,
    }
}

/// Redact the user's home directory from every path and free-text field in a
/// report, replacing it with `~` and normalizing separators to POSIX `/`.
pub fn redact_report(report: &mut Report, home: &Path) {
    for asset in &mut report.assets {
        asset.path = PathBuf::from(redact_path(&asset.path, Some(home)));
    }
    for finding in &mut report.findings {
        finding.target_path = PathBuf::from(redact_path(&finding.target_path, Some(home)));
        finding.message = redact_text(&finding.message, home);
        finding.remediation = redact_text(&finding.remediation, home);
    }
    for warning in &mut report.warnings {
        if let Some(path) = &warning.path {
            warning.path = Some(PathBuf::from(redact_path(path, Some(home))));
        }
        warning.message = redact_text(&warning.message, home);
    }
    for top in &mut report.summary.top_assets {
        top.path = PathBuf::from(redact_path(&top.path, Some(home)));
    }
    for deduction in &mut report.score.deductions {
        deduction.reason = redact_text(&deduction.reason, home);
    }
}

/// Replace literal occurrences of the home directory inside free text with `~`.
pub fn redact_text(text: &str, home: &Path) -> String {
    let raw = home.to_string_lossy();
    let normalized = normalize_separators(&raw);
    let mut out = text.to_string();
    if !normalized.is_empty() {
        out = out.replace(normalized.as_str(), "~");
    }
    if raw != normalized && !raw.is_empty() {
        out = out.replace(raw.as_ref(), "~");
    }
    out
}

/// Format an integer with thousands separators for readable terminal output.
pub fn format_tokens(value: usize) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, ch) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Escape text for safe inclusion in HTML or XML markup.
pub fn escape_markup(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_formatting_groups_thousands() {
        assert_eq!(format_tokens(0), "0");
        assert_eq!(format_tokens(999), "999");
        assert_eq!(format_tokens(1000), "1,000");
        assert_eq!(format_tokens(1234567), "1,234,567");
    }

    #[test]
    fn redact_text_replaces_home_occurrences() {
        let home = Path::new("/Users/alice");
        let text = "failed to read /Users/alice/.claude/rules/a.md";
        assert_eq!(
            redact_text(text, home),
            "failed to read ~/.claude/rules/a.md"
        );
    }
}
