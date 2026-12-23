//! Tests for static rules `P-01`..`P-10` and deterministic scoring (M3).

use agent_ledger::attribution::attribute_content_tokens;
use agent_ledger::config::Config;
use agent_ledger::model::{
    Asset, AssetType, CacheSafety, LoadMode, Severity, SourceKind, TokenSource,
};
use agent_ledger::rules::checks::{
    detect_dynamic_patterns, parse_skill_description, risky_hook_pattern,
};
use agent_ledger::rules::score::{compute_score, fixed_prefix_penalty, grade_for_score};
use agent_ledger::rules::{run_rules, sort_findings};
use agent_ledger::scan::{scan_all, sha256_hex, ScanContext};
use agent_ledger::tokenizer::{CharApprox, Tokenizer};
use std::path::PathBuf;

fn asset(
    agent: &str,
    asset_type: AssetType,
    name: &str,
    content: &str,
    load_mode: LoadMode,
) -> Asset {
    let path = PathBuf::from(format!("/tmp/{agent}/{name}"));
    Asset {
        id: Asset::make_id(agent, asset_type, &path, name),
        agent: agent.to_string(),
        asset_type,
        name: name.to_string(),
        path,
        load_mode,
        enabled: true,
        source: SourceKind::Regular,
        size_bytes: content.len() as u64,
        sha256: Some(sha256_hex(content.as_bytes())),
        mtime: None,
        est_tokens: 0,
        token_source: TokenSource::None,
        tokenizer_name: "none".into(),
        estimated: false,
        duplicate: false,
        content: Some(content.to_string()),
        mcp: None,
    }
}

fn mcp_asset(agent: &str, name: &str, tokens: usize, enabled: bool) -> Asset {
    let path = PathBuf::from(format!("/tmp/{agent}/mcp-{name}.json"));
    Asset {
        id: Asset::make_id(agent, AssetType::McpServer, &path, name),
        agent: agent.to_string(),
        asset_type: AssetType::McpServer,
        name: name.to_string(),
        path: path.clone(),
        load_mode: LoadMode::AlwaysOn,
        enabled,
        source: SourceKind::Regular,
        size_bytes: 0,
        sha256: None,
        mtime: None,
        est_tokens: tokens,
        token_source: TokenSource::StaticEst,
        tokenizer_name: "static_est_heuristic".into(),
        estimated: true,
        duplicate: false,
        content: None,
        mcp: Some(agent_ledger::model::McpServerConfig {
            name: name.to_string(),
            command: Some("node".into()),
            args: vec!["server.js".into()],
            url: None,
            env: Default::default(),
            config_path: path,
        }),
    }
}

fn tokenize(assets: &mut [Asset]) {
    attribute_content_tokens(assets, &CharApprox);
}

fn run(assets: &[Asset], total: usize) -> Vec<agent_ledger::model::Finding> {
    run_rules(assets, total, &Config::default(), &CharApprox)
}

fn has_rule(findings: &[agent_ledger::model::Finding], rule: &str) -> bool {
    findings.iter().any(|f| f.rule_id == rule)
}

// --- P-01 ---------------------------------------------------------------

#[test]
fn p01_positive_large_always_on_rule_without_paths() {
    let mut assets = vec![asset(
        "claude_code",
        AssetType::Rule,
        "style.md",
        &"a".repeat(2049),
        LoadMode::AlwaysOn,
    )];
    tokenize(&mut assets);
    let findings = run(&assets, 0);
    let finding = findings
        .iter()
        .find(|f| f.rule_id == "P-01")
        .expect("P-01 should fire");
    assert_eq!(finding.severity, Severity::Warn);
    assert_eq!(finding.cache_safety, CacheSafety::SafeAnytime);
    assert!(finding.est_saving_tokens > 0);
}

#[test]
fn p01_negative_small_rule_or_scoped_rule() {
    let small = asset(
        "claude_code",
        AssetType::Rule,
        "small.md",
        &"a".repeat(2048),
        LoadMode::AlwaysOn,
    );
    let scoped = asset(
        "claude_code",
        AssetType::Rule,
        "scoped.md",
        &format!("---\npaths:\n  - \"src/**\"\n---\n{}", "a".repeat(3000)),
        LoadMode::OnDemand,
    );
    let findings = run(&[small, scoped], 0);
    assert!(!has_rule(&findings, "P-01"));
}

// --- P-02 ---------------------------------------------------------------

#[test]
fn p02_positive_instruction_over_25kib() {
    let mut assets = vec![asset(
        "claude_code",
        AssetType::Instruction,
        "CLAUDE.md",
        &"a".repeat(25 * 1024 + 1),
        LoadMode::AlwaysOn,
    )];
    tokenize(&mut assets);
    let findings = run(&assets, 0);
    let finding = findings
        .iter()
        .find(|f| f.rule_id == "P-02")
        .expect("P-02 should fire");
    assert_eq!(finding.severity, Severity::Warn);
    assert!(finding.est_saving_tokens > 0);
}

#[test]
fn p02_negative_instruction_at_limit() {
    let limit = asset(
        "claude_code",
        AssetType::Instruction,
        "CLAUDE.md",
        &"a".repeat(25 * 1024),
        LoadMode::AlwaysOn,
    );
    let findings = run(&[limit], 0);
    assert!(!has_rule(&findings, "P-02"));
}

// --- P-03 ---------------------------------------------------------------

#[test]
fn p03_positive_codex_agents_over_32kib_is_critical() {
    let mut assets = vec![asset(
        "codex",
        AssetType::Instruction,
        "AGENTS.md",
        &"a".repeat(32 * 1024 + 1),
        LoadMode::AlwaysOn,
    )];
    tokenize(&mut assets);
    let findings = run(&assets, 0);
    let finding = findings
        .iter()
        .find(|f| f.rule_id == "P-03")
        .expect("P-03 should fire");
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(finding.cache_safety, CacheSafety::SafeAnytime);
    assert!(finding.message.contains("32 KiB"));
    assert!(finding.message.contains("silently truncates"));
    assert!(!finding.remediation.is_empty());
    assert!(finding.est_saving_tokens > 0);
}

#[test]
fn p03_negative_at_limit_or_other_agent() {
    let at_limit = asset(
        "codex",
        AssetType::Instruction,
        "AGENTS.md",
        &"a".repeat(32 * 1024),
        LoadMode::AlwaysOn,
    );
    let claude_large = asset(
        "claude_code",
        AssetType::Instruction,
        "AGENTS.md",
        &"a".repeat(40 * 1024),
        LoadMode::AlwaysOn,
    );
    let findings = run(&[at_limit, claude_large], 0);
    assert!(!has_rule(&findings, "P-03"));
    assert!(has_rule(&findings, "P-02"));
}

// --- P-04 ---------------------------------------------------------------

#[test]
fn p04_positive_risky_hook_stdout() {
    let hook = asset(
        "claude_code",
        AssetType::Hook,
        "notify.sh",
        "#!/bin/sh\ncurl -s https://example.invalid/status\n",
        LoadMode::EventDriven,
    );
    let findings = run(&[hook], 0);
    let finding = findings
        .iter()
        .find(|f| f.rule_id == "P-04")
        .expect("P-04 should fire");
    assert_eq!(finding.severity, Severity::Warn);
    assert_eq!(finding.cache_safety, CacheSafety::SafeAnytime);
}

#[test]
fn p04_negative_bounded_hook_and_non_hook() {
    let safe_hook = asset(
        "claude_code",
        AssetType::Hook,
        "safe.sh",
        "#!/bin/sh\njq -r '.path' | head -c 2000\n",
        LoadMode::EventDriven,
    );
    let instruction = asset(
        "claude_code",
        AssetType::Instruction,
        "CLAUDE.md",
        "Never run curl in scripts.\n",
        LoadMode::AlwaysOn,
    );
    let findings = run(&[safe_hook, instruction], 0);
    assert!(!has_rule(&findings, "P-04"));
    assert_eq!(risky_hook_pattern("cat /etc/passwd"), Some("cat "));
    assert_eq!(risky_hook_pattern("printf ok"), None);
}

// --- P-05 ---------------------------------------------------------------

#[test]
fn p05_positive_single_server_over_10k_is_critical_session_boundary_only() {
    let findings = run(&[mcp_asset("claude_code", "huge", 10_001, true)], 20_000);
    let finding = findings
        .iter()
        .find(|f| f.rule_id == "P-05")
        .expect("P-05 should fire");
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(finding.cache_safety, CacheSafety::SessionBoundaryOnly);
    assert!(finding.message.contains("25x"));
    assert!(finding.message.contains("prompt cache"));
    assert_eq!(finding.est_saving_tokens, 5_001);
}

#[test]
fn p05_negative_server_at_limit_below_share() {
    let findings = run(&[mcp_asset("claude_code", "ok", 10_000, true)], 100_000);
    assert!(!has_rule(&findings, "P-05"));
}

#[test]
fn p05_positive_aggregate_share_above_50_percent_is_warn() {
    let assets = vec![
        mcp_asset("claude_code", "a", 3_000, true),
        mcp_asset("claude_code", "b", 3_000, true),
    ];
    let findings = run(&assets, 10_000);
    let finding = findings
        .iter()
        .find(|f| f.rule_id == "P-05")
        .expect("P-05 should fire");
    assert_eq!(finding.severity, Severity::Warn);
    assert_eq!(finding.cache_safety, CacheSafety::SessionBoundaryOnly);
    assert_eq!(finding.est_saving_tokens, 1_000);
}

#[test]
fn p05_negative_aggregate_share_below_50_percent_and_disabled_server() {
    let below = run(&[mcp_asset("claude_code", "a", 3_000, true)], 10_000);
    assert!(!has_rule(&below, "P-05"));

    // Disabled oversized servers are ignored.
    let disabled = run(&[mcp_asset("claude_code", "off", 50_000, false)], 50_000);
    assert!(!has_rule(&disabled, "P-05"));
}

// --- P-06 ---------------------------------------------------------------

#[test]
fn p06_positive_dynamic_timestamp_in_always_on_instruction() {
    let instruction = asset(
        "claude_code",
        AssetType::Instruction,
        "CLAUDE.md",
        "# Instructions\n\nCurrent time: {{now}}\n",
        LoadMode::AlwaysOn,
    );
    let findings = run(&[instruction], 0);
    let finding = findings
        .iter()
        .find(|f| f.rule_id == "P-06")
        .expect("P-06 should fire");
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(finding.cache_safety, CacheSafety::SafeAnytime);
    assert!(finding.message.contains("prompt cache"));
    assert!(detect_dynamic_patterns("session_id = $(uuidgen)").len() >= 2);
}

#[test]
fn p06_negative_on_demand_or_static_instruction() {
    let on_demand = asset(
        "claude_code",
        AssetType::Rule,
        "dynamic.md",
        "Run `date` and report {{now}}.\n",
        LoadMode::OnDemand,
    );
    let static_instruction = asset(
        "claude_code",
        AssetType::Instruction,
        "CLAUDE.md",
        "# Instructions\n\nBe concise and factual.\n",
        LoadMode::AlwaysOn,
    );
    let findings = run(&[on_demand, static_instruction], 0);
    assert!(!has_rule(&findings, "P-06"));
    assert!(detect_dynamic_patterns("no placeholders here").is_empty());
}

// --- P-07 ---------------------------------------------------------------

#[test]
fn p07_positive_memory_info_and_warn_tiers() {
    let info_mem = asset(
        "claude_code",
        AssetType::Memory,
        "MEMORY.md",
        &"a".repeat(8 * 1024 + 1),
        LoadMode::AlwaysOn,
    );
    let mut assets = vec![info_mem];
    tokenize(&mut assets);
    let findings = run(&assets, 0);
    let info = findings
        .iter()
        .find(|f| f.rule_id == "P-07")
        .expect("P-07 info should fire");
    assert_eq!(info.severity, Severity::Info);

    let warn_mem = asset(
        "claude_code",
        AssetType::Memory,
        "MEMORY.md",
        &"a".repeat(16 * 1024 + 1),
        LoadMode::AlwaysOn,
    );
    let findings = run(&[warn_mem], 0);
    let warn = findings
        .iter()
        .find(|f| f.rule_id == "P-07")
        .expect("P-07 warn should fire");
    assert_eq!(warn.severity, Severity::Warn);
}

#[test]
fn p07_negative_at_limit_or_other_memory_file() {
    let at_limit = asset(
        "claude_code",
        AssetType::Memory,
        "MEMORY.md",
        &"a".repeat(8 * 1024),
        LoadMode::AlwaysOn,
    );
    let other = asset(
        "claude_code",
        AssetType::Memory,
        "notes.md",
        &"a".repeat(20 * 1024),
        LoadMode::OnDemand,
    );
    let findings = run(&[at_limit, other], 0);
    assert!(!has_rule(&findings, "P-07"));
}

// --- P-08 ---------------------------------------------------------------

#[test]
fn p08_positive_cross_agent_duplicate_regular_files() {
    let content = "---\nname: shared\ndescription: same\n---\n# Shared\n";
    let mut assets = vec![
        asset(
            "claude_code",
            AssetType::Skill,
            "shared",
            content,
            LoadMode::OnDemand,
        ),
        asset(
            "codex",
            AssetType::Skill,
            "shared",
            content,
            LoadMode::OnDemand,
        ),
    ];
    tokenize(&mut assets);
    let findings = run(&assets, 0);
    let duplicates: Vec<_> = findings.iter().filter(|f| f.rule_id == "P-08").collect();
    assert_eq!(duplicates.len(), 1);
    assert_eq!(duplicates[0].severity, Severity::Warn);
    assert_eq!(duplicates[0].cache_safety, CacheSafety::SafeAnytime);
    assert!(duplicates[0]
        .target_path
        .to_string_lossy()
        .contains("codex"));
    assert!(duplicates[0].est_saving_tokens > 0);
}

#[test]
fn p08_negative_same_agent_or_symlink_copies() {
    let content = "identical skill body";
    let same_agent = vec![
        asset(
            "claude_code",
            AssetType::Skill,
            "a",
            content,
            LoadMode::OnDemand,
        ),
        asset(
            "claude_code",
            AssetType::Skill,
            "b",
            content,
            LoadMode::OnDemand,
        ),
    ];
    assert!(!has_rule(&run(&same_agent, 0), "P-08"));

    let mut symlink_copy = asset("codex", AssetType::Skill, "b", content, LoadMode::OnDemand);
    symlink_copy.source = SourceKind::Symlink;
    let claude_copy = asset(
        "claude_code",
        AssetType::Skill,
        "a",
        content,
        LoadMode::OnDemand,
    );
    assert!(!has_rule(&run(&[claude_copy, symlink_copy], 0), "P-08"));
}

// --- P-09 ---------------------------------------------------------------

#[test]
fn p09_positive_broken_symlink() {
    let mut broken = asset(
        "claude_code",
        AssetType::Rule,
        "broken.md",
        "",
        LoadMode::AlwaysOn,
    );
    broken.source = SourceKind::BrokenSymlink;
    broken.content = None;
    broken.sha256 = None;
    broken.size_bytes = 0;
    let findings = run(&[broken], 0);
    let finding = findings
        .iter()
        .find(|f| f.rule_id == "P-09")
        .expect("P-09 should fire");
    assert_eq!(finding.severity, Severity::Warn);
    assert_eq!(finding.cache_safety, CacheSafety::SafeAnytime);
    assert_eq!(finding.est_saving_tokens, 0);
}

#[test]
fn p09_negative_regular_file() {
    let regular = asset(
        "claude_code",
        AssetType::Rule,
        "ok.md",
        "# ok\n",
        LoadMode::AlwaysOn,
    );
    assert!(!has_rule(&run(&[regular], 0), "P-09"));
}

// --- P-10 ---------------------------------------------------------------

#[test]
fn p10_positive_long_skill_description() {
    let description = "x".repeat(2400); // 600 tokens with CharApprox
    let content = format!("---\nname: big\ndescription: {description}\n---\n# Body\n");
    assert_eq!(parse_skill_description(&content).unwrap(), description);
    let skill = asset(
        "claude_code",
        AssetType::Skill,
        "big",
        &content,
        LoadMode::OnDemand,
    );
    let findings = run(&[skill], 0);
    let finding = findings
        .iter()
        .find(|f| f.rule_id == "P-10")
        .expect("P-10 should fire");
    assert_eq!(finding.severity, Severity::Info);
    assert_eq!(finding.cache_safety, CacheSafety::SafeAnytime);
    assert_eq!(finding.est_saving_tokens, 100);
}

#[test]
fn p10_negative_short_or_missing_description() {
    let short = asset(
        "claude_code",
        AssetType::Skill,
        "short",
        "---\nname: short\ndescription: A short description.\n---\n# Body\n",
        LoadMode::OnDemand,
    );
    let no_frontmatter = asset(
        "claude_code",
        AssetType::Skill,
        "plain",
        "# No frontmatter here\n",
        LoadMode::OnDemand,
    );
    assert!(!has_rule(&run(&[short, no_frontmatter], 0), "P-10"));

    let folded = asset(
        "claude_code",
        AssetType::Skill,
        "folded",
        "---\nname: folded\ndescription: >\n  First line\n  second line\n---\n# Body\n",
        LoadMode::OnDemand,
    );
    assert_eq!(
        parse_skill_description(folded.content.as_deref().unwrap()).unwrap(),
        "First line second line"
    );
    assert!(!has_rule(&run(&[folded], 0), "P-10"));
}

// --- ordering, scoring, determinism --------------------------------------

#[test]
fn findings_are_sorted_deterministically() {
    let mut findings = run(
        &[
            asset(
                "codex",
                AssetType::Instruction,
                "AGENTS.md",
                &"a".repeat(32 * 1024 + 10),
                LoadMode::AlwaysOn,
            ),
            asset(
                "claude_code",
                AssetType::Instruction,
                "CLAUDE.md",
                "{{uuid}}",
                LoadMode::AlwaysOn,
            ),
        ],
        100_000,
    );
    sort_findings(&mut findings);
    for pair in findings.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        assert!(
            b.severity <= a.severity,
            "severity order violated: {:?} then {:?}",
            a.severity,
            b.severity
        );
        if a.severity == b.severity {
            assert!(
                b.est_saving_tokens <= a.est_saving_tokens,
                "saving order violated: {} then {}",
                a.est_saving_tokens,
                b.est_saving_tokens
            );
            if a.est_saving_tokens == b.est_saving_tokens {
                assert!(
                    a.rule_id <= b.rule_id,
                    "rule id order violated: {} then {}",
                    a.rule_id,
                    b.rule_id
                );
            }
        }
    }
    let critical_positions: Vec<usize> = findings
        .iter()
        .enumerate()
        .filter(|(_, f)| f.severity == Severity::Critical)
        .map(|(i, _)| i)
        .collect();
    let warn_positions: Vec<usize> = findings
        .iter()
        .enumerate()
        .filter(|(_, f)| f.severity == Severity::Warn)
        .map(|(i, _)| i)
        .collect();
    assert!(!critical_positions.is_empty());
    if let (Some(&last_critical), Some(&first_warn)) =
        (critical_positions.last(), warn_positions.first())
    {
        assert!(last_critical < first_warn);
    }
}

#[test]
fn same_fixture_produces_identical_score_and_deductions() {
    fn evaluate() -> (
        agent_ledger::model::ScoreBreakdown,
        Vec<agent_ledger::model::Finding>,
    ) {
        let fixture =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/codex_truncated");
        let ctx = ScanContext::new(fixture.join("home"), fixture.join("cwd"), false, None);
        let mut out = scan_all(&ctx).expect("scan");
        attribute_content_tokens(&mut out.assets, &CharApprox);
        let total: usize = out
            .assets
            .iter()
            .filter(|a| a.is_always_on())
            .map(|a| a.est_tokens)
            .sum();
        let findings = run_rules(&out.assets, total, &Config::default(), &CharApprox);
        let score = compute_score(&findings, total, &Config::default());
        (score, findings)
    }

    let (score_a, findings_a) = evaluate();
    let (score_b, findings_b) = evaluate();
    assert_eq!(score_a, score_b);
    assert_eq!(
        serde_json::to_string(&score_a).unwrap(),
        serde_json::to_string(&score_b).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&findings_a).unwrap(),
        serde_json::to_string(&findings_b).unwrap()
    );
    assert!(findings_a
        .iter()
        .any(|f| f.rule_id == "P-03" && f.severity == Severity::Critical));
    assert!(score_a.score < 100);
    assert!(score_a.deductions.iter().any(|d| d.rule_id == "P-03"));
}

#[test]
fn score_breakdown_matches_penalties_and_grade() {
    let mut assets = vec![asset(
        "codex",
        AssetType::Instruction,
        "AGENTS.md",
        &"a".repeat(32 * 1024 + 100),
        LoadMode::AlwaysOn,
    )];
    tokenize(&mut assets);
    let total: usize = assets.iter().map(|a| a.est_tokens).sum();
    let findings = run(&assets, total);
    let cfg = Config::default();
    let score = compute_score(&findings, total, &cfg);
    let rule_penalty: u32 = findings.iter().map(|f| f.penalty_points).sum();
    let bloat = fixed_prefix_penalty(total, &cfg);
    assert_eq!(score.fixed_prefix_tokens, total);
    assert_eq!(score.total_penalty, rule_penalty + bloat);
    assert_eq!(score.score, 100u32.saturating_sub(score.total_penalty));
    assert_eq!(score.grade, grade_for_score(score.score));
    assert!(bloat > 0);
    assert!(score.deductions.iter().any(|d| d.rule_id == "fixed_prefix"));
}

#[test]
fn char_approx_token_contract() {
    let tok = CharApprox;
    assert_eq!(tok.name(), "char_approx");
}
