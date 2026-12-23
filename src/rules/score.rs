//! Deterministic health score calculation.

use crate::config::Config;
use crate::model::{Deduction, Finding, ScoreBreakdown};

/// Compute the 0-100 health score from findings and fixed-prefix size.
///
/// Starts at `100`, subtracts bounded per-finding penalties plus a fixed
/// prefix bloat penalty, clamps to `[0, 100]`, and maps to grade `A`..`F`.
pub fn compute_score(
    findings: &[Finding],
    total_always_on_tokens: usize,
    config: &Config,
) -> ScoreBreakdown {
    let mut deductions: Vec<Deduction> = Vec::new();
    let mut total_penalty: u32 = 0;

    for finding in findings {
        if finding.penalty_points == 0 {
            continue;
        }
        deductions.push(Deduction {
            rule_id: finding.rule_id.clone(),
            points: finding.penalty_points,
            reason: format!("[{}] {}", finding.severity.label(), finding.title),
        });
        total_penalty = total_penalty.saturating_add(finding.penalty_points);
    }

    let bloat_points = fixed_prefix_penalty(total_always_on_tokens, config);
    if bloat_points > 0 {
        deductions.push(Deduction {
            rule_id: "fixed_prefix".to_string(),
            points: bloat_points,
            reason: format!(
                "always-on fixed prefix is {} tokens ({} above the {} token allowance)",
                total_always_on_tokens,
                total_always_on_tokens.saturating_sub(config.thresholds.fixed_prefix_free_tokens),
                config.thresholds.fixed_prefix_free_tokens
            ),
        });
        total_penalty = total_penalty.saturating_add(bloat_points);
    }

    let score = 100u32.saturating_sub(total_penalty);
    ScoreBreakdown {
        score,
        grade: grade_for_score(score).to_string(),
        total_penalty,
        fixed_prefix_tokens: total_always_on_tokens,
        deductions,
    }
}

/// Fixed-prefix bloat penalty: 1 point per started 1,000 tokens above the
/// allowance, capped at `fixed_prefix_penalty_cap`.
pub fn fixed_prefix_penalty(total_always_on_tokens: usize, config: &Config) -> u32 {
    let free = config.thresholds.fixed_prefix_free_tokens;
    if total_always_on_tokens <= free {
        return 0;
    }
    let excess = total_always_on_tokens - free;
    let thousands = (excess as u128).div_ceil(1000) as u32;
    thousands
        .saturating_mul(config.thresholds.fixed_prefix_penalty_per_1k)
        .min(config.thresholds.fixed_prefix_penalty_cap)
}

/// Map a score to a letter grade.
pub fn grade_for_score(score: u32) -> &'static str {
    match score {
        90..=100 => "A",
        80..=89 => "B",
        70..=79 => "C",
        60..=69 => "D",
        _ => "F",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn grade_boundaries() {
        assert_eq!(grade_for_score(100), "A");
        assert_eq!(grade_for_score(90), "A");
        assert_eq!(grade_for_score(89), "B");
        assert_eq!(grade_for_score(80), "B");
        assert_eq!(grade_for_score(79), "C");
        assert_eq!(grade_for_score(70), "C");
        assert_eq!(grade_for_score(69), "D");
        assert_eq!(grade_for_score(60), "D");
        assert_eq!(grade_for_score(59), "F");
        assert_eq!(grade_for_score(0), "F");
    }

    #[test]
    fn fixed_prefix_penalty_is_stepwise_and_capped() {
        let cfg = Config::default();
        assert_eq!(fixed_prefix_penalty(0, &cfg), 0);
        assert_eq!(fixed_prefix_penalty(8_000, &cfg), 0);
        assert_eq!(fixed_prefix_penalty(8_001, &cfg), 1);
        assert_eq!(fixed_prefix_penalty(9_000, &cfg), 1);
        assert_eq!(fixed_prefix_penalty(9_001, &cfg), 2);
        assert_eq!(fixed_prefix_penalty(1_000_000, &cfg), 25);
    }

    #[test]
    fn score_is_clamped_to_zero() {
        let cfg = Config::default();
        let findings: Vec<Finding> = (0..10)
            .map(|i| Finding {
                rule_id: "P-03".into(),
                title: "big".into(),
                severity: crate::model::Severity::Critical,
                cache_safety: crate::model::CacheSafety::SafeAnytime,
                est_saving_tokens: 0,
                penalty_points: 20,
                target_path: format!("/tmp/{i}").into(),
                asset_id: None,
                message: "m".into(),
                remediation: "r".into(),
            })
            .collect();
        let breakdown = compute_score(&findings, 0, &cfg);
        assert_eq!(breakdown.score, 0);
        assert_eq!(breakdown.grade, "F");
        assert_eq!(breakdown.total_penalty, 200);
    }

    #[test]
    fn clean_fixture_scores_100_minus_optional_bloat() {
        let cfg = Config::default();
        let breakdown = compute_score(&[], 8_000, &cfg);
        assert_eq!(breakdown.score, 100);
        assert_eq!(breakdown.grade, "A");
        assert!(breakdown.deductions.is_empty());
    }
}
