//! Self-contained single-file HTML report renderer.
//!
//! The output has zero external CDN or script references: CSS and the stacked
//! bar SVG are inline, and no `<script>`, `<link>` or `<img>` tags are emitted.

use super::terminal::{load_mode_label, token_source_label};
use super::{escape_markup, format_tokens};
use crate::model::{Report, Severity};
use std::fmt::Write as _;

const PALETTE: [&str; 6] = [
    "#38bdf8", "#34d399", "#fbbf24", "#a78bfa", "#f472b6", "#a3e635",
];

fn grade_color(grade: &str) -> &'static str {
    match grade {
        "A" | "B" => "#34d399",
        "C" | "D" => "#fbbf24",
        _ => "#f87171",
    }
}

fn severity_class(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::Warn => "warn",
        Severity::Info => "info",
    }
}

/// Render a complete self-contained HTML report.
pub fn render_html(report: &Report) -> String {
    let summary = &report.summary;
    let mut html = String::new();

    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    html.push_str("<meta charset=\"utf-8\">\n");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    html.push_str("<title>Agent Ledger — Context Doctor Report</title>\n");
    html.push_str("<style>\n");
    html.push_str(
        r#":root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:#0b1220;color:#e2e8f0;font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif}
main{max-width:1040px;margin:0 auto;padding:40px 28px 56px}
header{display:flex;justify-content:space-between;gap:24px;align-items:flex-start;border-bottom:1px solid #1e293b;padding-bottom:24px}
.eyebrow{margin:0 0 6px;color:#7dd3fc;font-size:12px;letter-spacing:.18em;font-weight:700}
h1{margin:0;font-size:32px;letter-spacing:-.01em}
h2{margin:34px 0 12px;font-size:19px}
.meta{margin:8px 0 0;color:#94a3b8;font-size:13px}
.score{min-width:170px;text-align:center;border:1px solid #1e293b;border-radius:18px;padding:18px 22px;background:#0f1a2e}
.score .num{font-size:56px;font-weight:800;line-height:1}
.score .sub{color:#94a3b8;font-size:13px;margin-top:4px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin-top:24px}
.card{background:#0f1a2e;border:1px solid #1e293b;border-radius:14px;padding:16px 18px}
.card .label{display:block;color:#94a3b8;font-size:12px;letter-spacing:.08em;text-transform:uppercase}
.card .value{display:block;font-size:26px;font-weight:750;margin-top:4px}
.card .hint{display:block;color:#64748b;font-size:12px;margin-top:2px}
svg.stack{width:100%;height:52px;display:block;background:#0f1a2e;border-radius:12px;border:1px solid #1e293b}
.legend{list-style:none;margin:12px 0 0;padding:0;display:flex;flex-wrap:wrap;gap:10px 22px;color:#cbd5e1;font-size:13px}
.legend .dot{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:7px}
table{width:100%;border-collapse:collapse;font-size:13px;background:#0f1a2e;border:1px solid #1e293b;border-radius:12px;overflow:hidden}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid #1e293b;vertical-align:top}
th{color:#94a3b8;font-size:11px;letter-spacing:.08em;text-transform:uppercase;font-weight:700;background:#111d33}
tr:last-child td{border-bottom:0}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;color:#7dd3fc;word-break:break-all}
.finding{background:#0f1a2e;border:1px solid #1e293b;border-left:4px solid #475569;border-radius:12px;padding:14px 18px;margin-bottom:12px}
.finding.critical{border-left-color:#f87171}
.finding.warn{border-left-color:#fbbf24}
.finding.info{border-left-color:#38bdf8}
.finding h3{margin:0 0 6px;font-size:15px}
.badge{display:inline-block;font-size:11px;font-weight:750;letter-spacing:.06em;padding:2px 8px;border-radius:999px;margin-right:6px;vertical-align:1px}
.badge-critical{background:#7f1d1d;color:#fecaca}
.badge-warn{background:#78350f;color:#fde68a}
.badge-info{background:#0c4a6e;color:#bae6fd}
.badge-safety{background:#1e293b;color:#cbd5e1;font-weight:600}
.badge-safety.session_boundary_only{background:#4c1d95;color:#ddd6fe}
.finding p{margin:6px 0}
.finding .stats{color:#94a3b8;font-size:12px}
pre.fix{margin:10px 0 0;padding:10px 12px;background:#0b1220;border:1px solid #1e293b;border-radius:8px;white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;color:#cbd5e1}
.none{color:#64748b;font-style:italic}
ul.plain{margin:8px 0;padding-left:20px;color:#cbd5e1;font-size:13px}
footer{margin-top:40px;padding-top:16px;border-top:1px solid #1e293b;color:#64748b;font-size:12px;display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap}
"#,
    );
    html.push_str("</style>\n</head>\n<body>\n<main>\n");

    // Header.
    html.push_str("<header>\n<div>\n");
    html.push_str("<p class=\"eyebrow\">AGENT LEDGER · CONTEXT DOCTOR</p>\n");
    html.push_str("<h1>Agent Context Health Report</h1>\n");
    let _ = writeln!(
        html,
        "<p class=\"meta\">Generated {} · schema {} · tokenizer {} · read-only scan</p>",
        escape_markup(&report.generated_at),
        escape_markup(&report.schema_version),
        escape_markup(&summary.tokenizer_name)
    );
    html.push_str("</div>\n");
    let _ = writeln!(
        html,
        "<div class=\"score\"><div class=\"num\" style=\"color:{}\">{}</div><div class=\"sub\">/ 100 · Grade {}</div></div>",
        grade_color(&report.score.grade),
        report.score.score,
        escape_markup(&report.score.grade)
    );
    html.push_str("</header>\n");

    // Summary cards.
    html.push_str("<section class=\"cards\">\n");
    let _ = writeln!(
        html,
        "<div class=\"card\"><span class=\"label\">Fixed prefix</span><span class=\"value\">{}</span><span class=\"hint\">always-on tokens · estimated</span></div>",
        format_tokens(summary.total_always_on_tokens)
    );
    let _ = writeln!(
        html,
        "<div class=\"card\"><span class=\"label\">Always-on assets</span><span class=\"value\">{}</span><span class=\"hint\">of {} discovered</span></div>",
        summary.always_on_assets, summary.total_assets
    );
    let _ = writeln!(
        html,
        "<div class=\"card\"><span class=\"label\">MCP share</span><span class=\"value\">{:.1}%</span><span class=\"hint\">{} tokens · {} servers</span></div>",
        summary.mcp.fixed_prefix_share_percent,
        format_tokens(summary.mcp.total_tokens),
        summary.mcp.server_count
    );
    let _ = writeln!(
        html,
        "<div class=\"card\"><span class=\"label\">Findings</span><span class=\"value\">{}</span><span class=\"hint\">{} critical · {} warn · {} info</span></div>",
        report.findings.len(),
        summary.critical_count,
        summary.warn_count,
        summary.info_count
    );
    html.push_str("</section>\n");

    // Stacked bar: always-on tokens by agent.
    html.push_str("<section>\n<h2>Always-on fixed prefix by agent</h2>\n");
    let total_always_on: usize = summary
        .by_agent
        .values()
        .map(|entry| entry.always_on_tokens)
        .sum();
    html.push_str("<svg class=\"stack\" viewBox=\"0 0 800 44\" preserveAspectRatio=\"none\" role=\"img\" aria-label=\"Always-on tokens by agent\">");
    if total_always_on == 0 {
        html.push_str(
            "<rect x=\"0\" y=\"4\" width=\"800\" height=\"36\" rx=\"6\" fill=\"#1e293b\"></rect>",
        );
        html.push_str("<text x=\"400\" y=\"27\" text-anchor=\"middle\" fill=\"#94a3b8\" font-size=\"13\">No always-on tokens</text>");
    } else {
        let mut x = 0.0f64;
        for (index, (agent, entry)) in summary.by_agent.iter().enumerate() {
            if entry.always_on_tokens == 0 {
                continue;
            }
            let width = entry.always_on_tokens as f64 / total_always_on as f64 * 800.0;
            let share = entry.always_on_tokens as f64 * 100.0 / total_always_on as f64;
            let color = PALETTE[index % PALETTE.len()];
            let _ = writeln!(
                html,
                "<rect x=\"{x:.2}\" y=\"4\" width=\"{width:.2}\" height=\"36\" rx=\"4\" fill=\"{color}\"><title>{}: {} tokens ({:.1}%)</title></rect>",
                escape_markup(agent),
                format_tokens(entry.always_on_tokens),
                share
            );
            x += width;
        }
    }
    html.push_str("</svg>\n<ul class=\"legend\">\n");
    for (index, (agent, entry)) in summary.by_agent.iter().enumerate() {
        let share = if total_always_on > 0 {
            entry.always_on_tokens as f64 * 100.0 / total_always_on as f64
        } else {
            0.0
        };
        let _ = writeln!(
            html,
            "<li><span class=\"dot\" style=\"background:{}\"></span>{}</li>",
            PALETTE[index % PALETTE.len()],
            escape_markup(&format!(
                "{agent}: {} tokens ({share:.1}%)",
                format_tokens(entry.always_on_tokens)
            ))
        );
    }
    html.push_str("</ul>\n</section>\n");

    // Top burning assets.
    html.push_str("<section>\n<h2>Top burning assets</h2>\n");
    if summary.top_assets.is_empty() {
        html.push_str("<p class=\"none\">No tokenized assets found.</p>\n");
    } else {
        html.push_str("<table>\n<thead><tr><th>#</th><th>Asset</th><th>Agent</th><th>Type</th><th>Load mode</th><th class=\"num\">Tokens</th><th>Source</th><th>Path</th></tr></thead>\n<tbody>\n");
        for (index, top) in summary.top_assets.iter().enumerate() {
            let _ = writeln!(
                html,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td>{}</td><td><code>{}</code></td></tr>",
                index + 1,
                escape_markup(&top.name),
                escape_markup(&top.agent),
                escape_markup(top.asset_type.code()),
                escape_markup(load_mode_label(top.load_mode)),
                format_tokens(top.est_tokens),
                escape_markup(token_source_label(top.token_source)),
                escape_markup(&top.path.to_string_lossy())
            );
        }
        html.push_str("</tbody>\n</table>\n");
    }
    html.push_str("</section>\n");

    // Findings.
    html.push_str("<section>\n<h2>Findings</h2>\n");
    if report.findings.is_empty() {
        html.push_str("<p class=\"none\">No static rule violations detected.</p>\n");
    } else {
        for finding in &report.findings {
            let severity = severity_class(finding.severity);
            let _ = writeln!(
                html,
                "<article class=\"finding {severity}\">\n<h3><span class=\"badge badge-{severity}\">{}</span><span class=\"badge badge-safety {}\">{}</span>{} · {}</h3>",
                finding.severity.label(),
                finding.cache_safety.label(),
                finding.cache_safety.label(),
                escape_markup(&finding.rule_id),
                escape_markup(&finding.title)
            );
            let _ = writeln!(
                html,
                "<p>Target: <code>{}</code></p>",
                escape_markup(&finding.target_path.to_string_lossy())
            );
            let _ = writeln!(html, "<p>{}</p>", escape_markup(&finding.message));
            let _ = writeln!(
                html,
                "<p class=\"stats\">Estimated saving: ~{} tokens · score penalty: -{}</p>",
                format_tokens(finding.est_saving_tokens),
                finding.penalty_points
            );
            let _ = writeln!(
                html,
                "<pre class=\"fix\">{}</pre>\n</article>",
                escape_markup(&finding.remediation)
            );
        }
    }
    html.push_str("</section>\n");

    // Score deductions.
    html.push_str("<section>\n<h2>Score deductions</h2>\n");
    if report.score.deductions.is_empty() {
        html.push_str("<p class=\"none\">No deductions — full score.</p>\n");
    } else {
        html.push_str("<table>\n<thead><tr><th>Rule</th><th class=\"num\">Points</th><th>Reason</th></tr></thead>\n<tbody>\n");
        for deduction in &report.score.deductions {
            let _ = writeln!(
                html,
                "<tr><td>{}</td><td class=\"num\">-{}</td><td>{}</td></tr>",
                escape_markup(&deduction.rule_id),
                deduction.points,
                escape_markup(&deduction.reason)
            );
        }
        html.push_str("</tbody>\n</table>\n");
    }
    html.push_str("</section>\n");

    // Warnings.
    html.push_str("<section>\n<h2>Warnings</h2>\n");
    if report.warnings.is_empty() {
        html.push_str("<p class=\"none\">No warnings.</p>\n");
    } else {
        html.push_str("<ul class=\"plain\">\n");
        for warning in &report.warnings {
            let path_part = warning
                .path
                .as_ref()
                .map(|path| format!(" ({})", path.display()))
                .unwrap_or_default();
            let _ = writeln!(
                html,
                "<li>[{}] {}: {}{}</li>",
                escape_markup(&warning.agent),
                escape_markup(&warning.kind),
                escape_markup(&warning.message),
                escape_markup(&path_part)
            );
        }
        html.push_str("</ul>\n");
    }
    html.push_str("</section>\n");

    html.push_str("<footer>\n");
    let _ = write!(
        html,
        "<span>Agent Ledger v0.1 · schema {} · generated {}</span><span>Read-only scan · no files modified</span>",
        escape_markup(&report.schema_version),
        escape_markup(&report.generated_at)
    );
    html.push_str("\n</footer>\n</main>\n</body>\n</html>\n");
    html
}
