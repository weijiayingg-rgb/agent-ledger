//! Versioned JSON renderers (`schema_version = "0.1"`).

use crate::model::{Asset, Report, ScanWarning, Summary, SCHEMA_VERSION};
use crate::rules::RULE_CATALOG;
use serde::Serialize;

#[derive(Serialize)]
struct ScanJson<'a> {
    schema_version: &'static str,
    generated_at: &'a str,
    command: &'static str,
    summary: &'a Summary,
    assets: &'a [Asset],
    warnings: &'a [ScanWarning],
}

#[derive(Serialize)]
struct CostJson<'a> {
    schema_version: &'static str,
    generated_at: &'a str,
    command: &'static str,
    summary: &'a Summary,
    warnings: &'a [ScanWarning],
}

#[derive(Serialize)]
struct RulesJson {
    schema_version: &'static str,
    rules: &'static [crate::rules::RuleMeta],
}

fn pretty<T: Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string_pretty(value).map_err(|err| format!("failed to serialize JSON: {err}"))
}

/// Render the full doctor report as pretty JSON.
pub fn render_report(report: &Report) -> Result<String, String> {
    pretty(report)
}

/// Render `ledger scan --format json`.
pub fn render_scan(report: &Report) -> Result<String, String> {
    pretty(&ScanJson {
        schema_version: SCHEMA_VERSION,
        generated_at: &report.generated_at,
        command: "scan",
        summary: &report.summary,
        assets: &report.assets,
        warnings: &report.warnings,
    })
}

/// Render `ledger cost --format json` (summary contains total always-on
/// tokens, per-agent and per-type breakdowns, top assets, and cache model).
pub fn render_cost(report: &Report) -> Result<String, String> {
    pretty(&CostJson {
        schema_version: SCHEMA_VERSION,
        generated_at: &report.generated_at,
        command: "cost",
        summary: &report.summary,
        warnings: &report.warnings,
    })
}

/// Render `ledger rules --format json`.
pub fn render_rules() -> Result<String, String> {
    pretty(&RulesJson {
        schema_version: SCHEMA_VERSION,
        rules: &RULE_CATALOG,
    })
}
