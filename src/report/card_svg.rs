//! Redacted 1200×630 SVG share card renderer.

use super::{escape_markup, format_tokens};
use crate::model::{Report, Severity};
use std::fmt::Write as _;

fn grade_color(grade: &str) -> &'static str {
    match grade {
        "A" | "B" => "#34d399",
        "C" | "D" => "#fbbf24",
        _ => "#f87171",
    }
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Render the shareable SVG card (1200×630).
///
/// All paths come from the (already redacted) report; when rendered with the
/// default redaction, the user's home directory appears as `~/...`.
pub fn render_card(report: &Report) -> String {
    let summary = &report.summary;
    let color = grade_color(&report.score.grade);
    let mut svg = String::new();

    svg.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    svg.push_str(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"1200\" height=\"630\" viewBox=\"0 0 1200 630\" role=\"img\" aria-label=\"Agent Ledger Context Doctor share card\" font-family=\"'SF Pro Display', 'Segoe UI', Helvetica, Arial, sans-serif\">\n",
    );
    svg.push_str("<defs>\n<linearGradient id=\"bg\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\">\n<stop offset=\"0%\" stop-color=\"#0b1220\"/>\n<stop offset=\"100%\" stop-color=\"#111c33\"/>\n</linearGradient>\n</defs>\n");
    svg.push_str("<rect width=\"1200\" height=\"630\" fill=\"url(#bg)\"/>\n");
    svg.push_str("<rect x=\"22\" y=\"22\" width=\"1156\" height=\"586\" rx=\"28\" fill=\"#0f1a2e\" stroke=\"#1e3a5f\" stroke-width=\"2\"/>\n");

    // Brand.
    svg.push_str("<text x=\"64\" y=\"78\" fill=\"#7dd3fc\" font-size=\"18\" font-weight=\"700\" letter-spacing=\"3.2\">AGENT LEDGER · CONTEXT DOCTOR</text>\n");
    svg.push_str("<line x1=\"64\" y1=\"104\" x2=\"1136\" y2=\"104\" stroke=\"#1e3a5f\" stroke-width=\"1.5\"/>\n");

    // Score ring + number.
    svg.push_str("<text x=\"220\" y=\"158\" fill=\"#94a3b8\" font-size=\"13\" font-weight=\"700\" letter-spacing=\"2.4\" text-anchor=\"middle\">HEALTH SCORE</text>\n");
    let circumference = 2.0 * std::f64::consts::PI * 116.0;
    let dash = circumference * (report.score.score.min(100) as f64 / 100.0);
    let _ = writeln!(
        svg,
        "<circle cx=\"220\" cy=\"292\" r=\"116\" fill=\"none\" stroke=\"#1e293b\" stroke-width=\"16\"/>"
    );
    let _ = writeln!(
        svg,
        "<circle cx=\"220\" cy=\"292\" r=\"116\" fill=\"none\" stroke=\"{color}\" stroke-width=\"16\" stroke-linecap=\"round\" stroke-dasharray=\"{dash:.1} {:.1}\" transform=\"rotate(-90 220 292)\"/>",
        (circumference - dash).max(0.1)
    );
    let _ = writeln!(
        svg,
        "<text x=\"220\" y=\"322\" fill=\"{color}\" font-size=\"92\" font-weight=\"800\" text-anchor=\"middle\">{}</text>",
        report.score.score
    );
    svg.push_str("<text x=\"220\" y=\"356\" fill=\"#94a3b8\" font-size=\"17\" text-anchor=\"middle\">/ 100</text>\n");
    let _ = writeln!(
        svg,
        "<text x=\"220\" y=\"472\" fill=\"{color}\" font-size=\"26\" font-weight=\"800\" letter-spacing=\"1.5\" text-anchor=\"middle\">GRADE {}</text>",
        escape_markup(&report.score.grade)
    );

    // Fixed prefix total.
    svg.push_str("<text x=\"430\" y=\"150\" fill=\"#7dd3fc\" font-size=\"14\" font-weight=\"700\" letter-spacing=\"2.4\">FIXED PREFIX TOKENS</text>\n");
    let _ = writeln!(
        svg,
        "<text x=\"430\" y=\"212\" fill=\"#f8fafc\" font-size=\"62\" font-weight=\"800\">{}</text>",
        format_tokens(summary.total_always_on_tokens)
    );
    let subline = format!(
        "always-on tokens · {} assets · MCP {} ({:.1}%) · {}",
        summary.always_on_assets,
        format_tokens(summary.mcp.total_tokens),
        summary.mcp.fixed_prefix_share_percent,
        summary.tokenizer_name
    );
    let _ = writeln!(
        svg,
        "<text x=\"430\" y=\"244\" fill=\"#94a3b8\" font-size=\"15\">{}</text>",
        escape_markup(&truncate(&subline, 72))
    );

    // Top 3 burners.
    svg.push_str("<text x=\"430\" y=\"294\" fill=\"#7dd3fc\" font-size=\"14\" font-weight=\"700\" letter-spacing=\"2.4\">TOP 3 BURNERS</text>\n");
    if summary.top_assets.is_empty() {
        svg.push_str("<text x=\"430\" y=\"330\" fill=\"#64748b\" font-size=\"17\">No tokenized assets found</text>\n");
    } else {
        for (index, top) in summary.top_assets.iter().take(3).enumerate() {
            let base = 328 + index * 54;
            let _ = writeln!(
                svg,
                "<text x=\"430\" y=\"{base}\" fill=\"#64748b\" font-size=\"16\" font-weight=\"700\">#{}</text>",
                index + 1
            );
            let _ = writeln!(
                svg,
                "<text x=\"462\" y=\"{base}\" fill=\"#f1f5f9\" font-size=\"19\" font-weight=\"700\">{}</text>",
                escape_markup(&truncate(&top.name, 36))
            );
            let _ = writeln!(
                svg,
                "<text x=\"1136\" y=\"{base}\" fill=\"#e2e8f0\" font-size=\"19\" font-weight=\"700\" text-anchor=\"end\">{}</text>",
                format_tokens(top.est_tokens)
            );
            let path = top.path.to_string_lossy();
            let _ = writeln!(
                svg,
                "<text x=\"462\" y=\"{}\" fill=\"#94a3b8\" font-size=\"13\">{}</text>",
                base + 21,
                escape_markup(&truncate(&path, 82))
            );
        }
    }

    // Critical alerts.
    svg.push_str("<text x=\"430\" y=\"498\" fill=\"#fca5a5\" font-size=\"14\" font-weight=\"700\" letter-spacing=\"2.4\">CRITICAL ALERTS</text>\n");
    let critical: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| finding.severity == Severity::Critical)
        .collect();
    if critical.is_empty() {
        svg.push_str("<text x=\"430\" y=\"528\" fill=\"#34d399\" font-size=\"17\" font-weight=\"600\">None — no critical findings</text>\n");
    } else {
        for (index, finding) in critical.iter().take(2).enumerate() {
            let mut line = format!("{} · {}", finding.rule_id, truncate(&finding.title, 58));
            if index == 1 && critical.len() > 2 {
                let _ = write!(line, " (+{} more)", critical.len() - 2);
            }
            let _ = writeln!(
                svg,
                "<text x=\"430\" y=\"{}\" fill=\"#fecaca\" font-size=\"16\">{}</text>",
                528 + index * 24,
                escape_markup(&truncate(&line, 84))
            );
        }
    }

    // Footer.
    svg.push_str("<line x1=\"64\" y1=\"580\" x2=\"1136\" y2=\"580\" stroke=\"#1e3a5f\" stroke-width=\"1.5\"/>\n");
    let footer_left = format!(
        "Read-only scan · agent-ledger v0.1 · schema {} · {}",
        report.schema_version, report.generated_at
    );
    let _ = writeln!(
        svg,
        "<text x=\"64\" y=\"608\" fill=\"#64748b\" font-size=\"13\">{}</text>",
        escape_markup(&truncate(&footer_left, 82))
    );
    svg.push_str("<text x=\"1136\" y=\"608\" fill=\"#64748b\" font-size=\"13\" text-anchor=\"end\">No files modified</text>\n");
    svg.push_str("</svg>\n");
    svg
}
