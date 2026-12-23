//! Terminal report renderer with `NO_COLOR` / non-TTY fallback.
//!
//! Severity and cache-safety are always printed as text labels; color is only
//! an optional extra when stdout is a TTY and `NO_COLOR` is not set.

use super::format_tokens;
use crate::model::{CacheSafety, LoadMode, Report, Severity, SourceKind, TokenSource};
use crate::rules::RULE_CATALOG;
use std::io::IsTerminal;

/// ANSI styling helper that degrades to plain text.
#[derive(Debug, Clone, Copy)]
pub struct Style {
    enabled: bool,
}

impl Style {
    /// Detect color support from `NO_COLOR`, `TERM=dumb` and TTY status.
    pub fn detect() -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty());
        let dumb_term = std::env::var_os("TERM").is_some_and(|value| value == "dumb");
        Self {
            enabled: !no_color && !dumb_term && std::io::stdout().is_terminal(),
        }
    }

    /// Plain style without ANSI escapes (used in tests).
    pub fn plain() -> Self {
        Self { enabled: false }
    }

    /// Whether ANSI color is enabled.
    pub fn enabled(self) -> bool {
        self.enabled
    }

    fn wrap(self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn bold(self, text: &str) -> String {
        self.wrap("1", text)
    }

    fn dim(self, text: &str) -> String {
        self.wrap("2", text)
    }

    fn red(self, text: &str) -> String {
        self.wrap("31;1", text)
    }

    fn yellow(self, text: &str) -> String {
        self.wrap("33", text)
    }

    fn green(self, text: &str) -> String {
        self.wrap("32", text)
    }

    fn cyan(self, text: &str) -> String {
        self.wrap("36", text)
    }

    fn magenta(self, text: &str) -> String {
        self.wrap("35", text)
    }

    fn severity(self, severity: Severity) -> String {
        let label = format!("[{}]", severity.label());
        match severity {
            Severity::Critical => self.red(&label),
            Severity::Warn => self.yellow(&label),
            Severity::Info => self.cyan(&label),
        }
    }

    fn safety(self, safety: CacheSafety) -> String {
        let label = safety.label();
        match safety {
            CacheSafety::SafeAnytime => self.dim(label),
            CacheSafety::SessionBoundaryOnly => self.magenta(label),
        }
    }

    fn grade(self, grade: &str) -> String {
        match grade {
            "A" => self.green(grade),
            "B" => self.green(grade),
            "C" => self.yellow(grade),
            "D" => self.yellow(grade),
            _ => self.red(grade),
        }
    }
}

/// Snake-case label for a [`LoadMode`].
pub fn load_mode_label(mode: LoadMode) -> &'static str {
    match mode {
        LoadMode::AlwaysOn => "always_on",
        LoadMode::OnDemand => "on_demand",
        LoadMode::EventDriven => "event_driven",
        LoadMode::ConfigOnly => "config_only",
    }
}

fn source_label(source: SourceKind) -> &'static str {
    match source {
        SourceKind::Regular => "regular",
        SourceKind::Symlink => "symlink",
        SourceKind::BrokenSymlink => "broken_symlink",
    }
}

/// Snake-case label for a [`TokenSource`].
pub fn token_source_label(source: TokenSource) -> &'static str {
    match source {
        TokenSource::Tokenizer => "tokenizer",
        TokenSource::StaticEst => "static_est",
        TokenSource::SessionLog => "session_log",
        TokenSource::McpProbe => "mcp_probe",
        TokenSource::None => "none",
    }
}

/// Render the full `ledger doctor` terminal report.
pub fn render_doctor(report: &Report) -> String {
    render_doctor_with(report, Style::detect())
}

/// Render the doctor report with an explicit style.
pub fn render_doctor_with(report: &Report, style: Style) -> String {
    let mut out = String::new();
    let summary = &report.summary;

    out.push_str(&style.bold("Agent Ledger — Context Doctor"));
    out.push_str(&format!(" (schema {})\n", report.schema_version));
    out.push_str(&format!(
        "{} {}\n\n",
        style.dim("Generated:"),
        report.generated_at
    ));

    // Score header.
    let score_line = format!("{}/100", report.score.score);
    out.push_str(&format!(
        "{}  {}  {} {}\n",
        style.bold("Health score:"),
        style.bold(&score_line),
        style.bold("Grade:"),
        style.grade(&report.score.grade)
    ));
    out.push_str(&format!(
        "{} {} always-on tokens across {} {} (tokenizer: {})\n",
        style.bold("Fixed prefix:"),
        format_tokens(summary.total_always_on_tokens),
        summary.always_on_assets,
        if summary.always_on_assets == 1 {
            "asset"
        } else {
            "assets"
        },
        summary.tokenizer_name
    ));
    out.push_str(&format!(
        "{} {} tokens ({:.1}% of fixed prefix) across {} configured servers\n",
        style.bold("MCP servers:"),
        format_tokens(summary.mcp.total_tokens),
        summary.mcp.fixed_prefix_share_percent,
        summary.mcp.server_count
    ));
    out.push_str(&format!(
        "{} cache hit = {:.2}x base input, cache write/miss = {:.2}x base input\n",
        style.bold("Cache model:"),
        summary.cache_model.hit_multiplier,
        summary.cache_model.write_multiplier
    ));
    if summary.partial {
        out.push_str(&format!(
            "{} partial scan: {}\n",
            style.yellow("Notice:"),
            summary.partial_agents.join(", ")
        ));
    }
    out.push('\n');

    // Top burning assets.
    out.push_str(&style.bold("Top burning assets"));
    out.push_str(&format!(" (top {}, estimated)\n", summary.top_assets.len()));
    if summary.top_assets.is_empty() {
        out.push_str("  (no tokenized assets found)\n");
    } else {
        out.push_str(&format!(
            "  {:>2}  {:>9}  {:<12} {:<12} {:<5} {:<17} {}\n",
            "#", "TOKENS", "LOAD_MODE", "AGENT", "TYPE", "TOKEN_SOURCE", "ASSET / PATH"
        ));
        for (index, top) in summary.top_assets.iter().enumerate() {
            out.push_str(&format!(
                "  {:>2}  {:>9}  {:<12} {:<12} {:<5} {:<17} {} — {}\n",
                index + 1,
                format_tokens(top.est_tokens),
                load_mode_label(top.load_mode),
                top.agent,
                top.asset_type.code(),
                token_source_label(top.token_source),
                top.name,
                top.path.display()
            ));
        }
    }
    out.push('\n');

    // Findings.
    out.push_str(&style.bold("Findings"));
    out.push_str(&format!(
        " ({}: {} critical, {} warn, {} info)\n",
        report.findings.len(),
        summary.critical_count,
        summary.warn_count,
        summary.info_count
    ));
    if report.findings.is_empty() {
        out.push_str("  none — no static rule violations detected\n");
    } else {
        for finding in &report.findings {
            out.push_str(&format!(
                "{} {} {}\n",
                style.severity(finding.severity),
                style.bold(&finding.rule_id),
                finding.title
            ));
            out.push_str(&format!("  target: {}\n", finding.target_path.display()));
            out.push_str(&format!(
                "  cache_safety: {} | saving: ~{} tokens | penalty: -{}\n",
                style.safety(finding.cache_safety),
                format_tokens(finding.est_saving_tokens),
                finding.penalty_points
            ));
            out.push_str(&format!("  {}\n", finding.message));
            let mut remedy_lines = finding.remediation.lines();
            if let Some(first) = remedy_lines.next() {
                out.push_str(&format!("  fix: {first}\n"));
            }
            for line in remedy_lines {
                out.push_str(&format!("       {line}\n"));
            }
        }
    }
    out.push('\n');

    // Score deductions.
    out.push_str(&style.bold("Score deductions"));
    out.push_str(&format!(
        " (total penalty: -{}, score {})\n",
        report.score.total_penalty, report.score.score
    ));
    if report.score.deductions.is_empty() {
        out.push_str("  none\n");
    } else {
        for deduction in &report.score.deductions {
            out.push_str(&format!(
                "  -{:<3} {:<13} {}\n",
                deduction.points, deduction.rule_id, deduction.reason
            ));
        }
    }
    out.push('\n');

    // Scan / probe warnings.
    out.push_str(&style.bold("Warnings"));
    out.push_str(&format!(" ({})\n", report.warnings.len()));
    if report.warnings.is_empty() {
        out.push_str("  none\n");
    } else {
        for warning in &report.warnings {
            let path_part = warning
                .path
                .as_ref()
                .map(|path| format!(" ({})", path.display()))
                .unwrap_or_default();
            out.push_str(&format!(
                "  [{}] {}: {}{}\n",
                warning.agent, warning.kind, warning.message, path_part
            ));
        }
    }

    out
}

/// Render the `ledger scan` terminal view.
pub fn render_scan(report: &Report) -> String {
    render_scan_with(report, Style::detect())
}

/// Render the scan view with an explicit style.
pub fn render_scan_with(report: &Report, style: Style) -> String {
    let mut out = String::new();
    out.push_str(&style.bold("Agent Ledger — Scan"));
    out.push_str(&format!(" (schema {})\n", report.schema_version));
    out.push_str(&format!(
        "{} assets discovered | always-on tokens: {} | warnings: {}\n\n",
        report.assets.len(),
        format_tokens(report.summary.total_always_on_tokens),
        report.warnings.len()
    ));
    out.push_str(&format!(
        "{:<12} {:<5} {:<12} {:<14} {:>9} {:<14} {:<22} {}\n",
        "AGENT", "TYPE", "LOAD_MODE", "SOURCE", "TOKENS", "TOKEN_SOURCE", "NAME", "PATH"
    ));
    for asset in &report.assets {
        out.push_str(&format!(
            "{:<12} {:<5} {:<12} {:<14} {:>9} {:<14} {:<22} {}\n",
            asset.agent,
            asset.asset_type.code(),
            load_mode_label(asset.load_mode),
            source_label(asset.source),
            format_tokens(asset.est_tokens),
            token_source_label(asset.token_source),
            asset.name,
            asset.path.display()
        ));
    }
    if !report.warnings.is_empty() {
        out.push('\n');
        out.push_str(&style.bold("Warnings"));
        out.push('\n');
        for warning in &report.warnings {
            let path_part = warning
                .path
                .as_ref()
                .map(|path| format!(" ({})", path.display()))
                .unwrap_or_default();
            out.push_str(&format!(
                "  [{}] {}: {}{}\n",
                warning.agent, warning.kind, warning.message, path_part
            ));
        }
    }
    out
}

/// Render the `ledger cost` terminal view.
pub fn render_cost(report: &Report) -> String {
    render_cost_with(report, Style::detect())
}

/// Render the cost view with an explicit style.
pub fn render_cost_with(report: &Report, style: Style) -> String {
    let summary = &report.summary;
    let mut out = String::new();
    out.push_str(&style.bold("Agent Ledger — Cost summary"));
    out.push_str(&format!(" (schema {})\n\n", report.schema_version));

    out.push_str(&format!(
        "Total always-on fixed-prefix tokens: {}\n",
        style.bold(&format_tokens(summary.total_always_on_tokens))
    ));
    out.push_str(&format!(
        "All tokenized assets (incl. on-demand): {}\n",
        format_tokens(summary.total_assets_tokens)
    ));
    out.push_str(&format!(
        "MCP servers: {} configured, {} tokens ({:.1}% of fixed prefix)\n",
        summary.mcp.server_count,
        format_tokens(summary.mcp.total_tokens),
        summary.mcp.fixed_prefix_share_percent
    ));
    out.push_str(&format!(
        "Tokenizer: {} (estimated values are labelled by token_source)\n\n",
        summary.tokenizer_name
    ));

    out.push_str(&style.bold("Breakdown by agent"));
    out.push('\n');
    for (agent, entry) in &summary.by_agent {
        out.push_str(&format!(
            "  {:<14} assets={:<4} always_on={:>9}  all_tokens={:>9}\n",
            agent,
            entry.assets,
            format_tokens(entry.always_on_tokens),
            format_tokens(entry.total_tokens)
        ));
    }
    out.push('\n');

    out.push_str(&style.bold("Breakdown by asset type"));
    out.push('\n');
    for (code, entry) in &summary.by_asset_type {
        out.push_str(&format!(
            "  {:<5} {:<14} assets={:<4} always_on={:>9}  all_tokens={:>9}\n",
            code,
            entry.label,
            entry.assets,
            format_tokens(entry.always_on_tokens),
            format_tokens(entry.total_tokens)
        ));
    }
    out.push('\n');

    out.push_str(&style.bold(&format!(
        "Top {} burning assets (sorted descending)",
        summary.top_assets.len()
    )));
    out.push('\n');
    for (index, top) in summary.top_assets.iter().enumerate() {
        out.push_str(&format!(
            "  {:>2}. {:>9}  {:<12} {:<5} {} ({}) — {}\n",
            index + 1,
            format_tokens(top.est_tokens),
            top.agent,
            top.asset_type.code(),
            top.name,
            load_mode_label(top.load_mode),
            top.path.display()
        ));
    }
    out.push('\n');

    out.push_str(&style.bold("Cache model"));
    out.push('\n');
    out.push_str(&format!(
        "  cache hit: {:.2}x base input price\n",
        summary.cache_model.hit_multiplier
    ));
    out.push_str(&format!(
        "  cache write/miss: {:.2}x base input price\n",
        summary.cache_model.write_multiplier
    ));
    out.push_str(&format!("  {}\n", summary.cache_model.note));
    out.push_str(&format!(
        "  potential saving from findings: ~{} tokens\n",
        format_tokens(summary.potential_saving_tokens)
    ));

    if !report.warnings.is_empty() {
        out.push('\n');
        out.push_str(&style.bold("Warnings"));
        out.push('\n');
        for warning in &report.warnings {
            out.push_str(&format!(
                "  [{}] {}: {}\n",
                warning.agent, warning.kind, warning.message
            ));
        }
    }
    out
}

/// Render the `ledger rules` catalog.
pub fn render_rules(style: Style) -> String {
    let mut out = String::new();
    out.push_str(&style.bold("Agent Ledger — Static rules"));
    out.push_str(" (P-01..P-10, deterministic, zero LLM calls)\n\n");
    for meta in &RULE_CATALOG {
        out.push_str(&format!(
            "{} {}  cache_safety={}  penalty=-{}\n",
            style.bold(meta.id),
            style.severity(meta.default_severity),
            meta.cache_safety.label(),
            meta.penalty
        ));
        out.push_str(&format!("  {}\n", meta.title));
        out.push_str(&format!("  {}\n\n", meta.description));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::scan::ScanContext;
    use crate::tokenizer::CharApprox;
    use std::path::PathBuf;

    fn fixture_report() -> Report {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/claude_basic");
        let ctx = ScanContext::new(root.join("home"), root.join("cwd"), false, None);
        let analysis =
            super::super::analyze(&ctx, false, &CharApprox, &Config::default()).expect("analysis");
        super::super::build_report("doctor", analysis, "2026-01-01T00:00:00Z".to_string())
    }

    #[test]
    fn plain_style_renders_no_ansi_escapes() {
        let report = fixture_report();
        let text = render_doctor_with(&report, Style::plain());
        assert!(!text.contains('\x1b'));
        assert!(text.contains("Health score:"));
        assert!(text.contains("cache_safety:"));
        assert!(text.contains("safe_anytime"));
    }

    #[test]
    fn colored_style_adds_ansi_only_when_enabled() {
        let report = fixture_report();
        let colored = render_doctor_with(&report, Style { enabled: true });
        assert!(colored.contains('\x1b'));
        let plain = render_doctor_with(&report, Style::plain());
        assert!(!plain.contains('\x1b'));
    }

    #[test]
    fn cost_and_scan_and_rules_renderers_include_required_sections() {
        let report = fixture_report();
        let cost = render_cost_with(&report, Style::plain());
        assert!(cost.contains("Total always-on fixed-prefix tokens"));
        assert!(cost.contains("Breakdown by agent"));
        assert!(cost.contains("Breakdown by asset type"));
        assert!(cost.contains("cache hit: 0.05x"));
        assert!(cost.contains("cache write/miss: 1.25x"));
        let scan = render_scan_with(&report, Style::plain());
        assert!(scan.contains("CLAUDE.md"));
        assert!(scan.contains("AGENT"));
        let rules = render_rules(Style::plain());
        for index in 1..=10 {
            assert!(rules.contains(&format!("P-{index:02}")));
        }
    }
}
