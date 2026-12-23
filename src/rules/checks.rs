//! Implementations of static rules `P-01`..`P-10`.

use crate::config::*;
use crate::model::{
    Asset, AssetType, CacheSafety, Finding, LoadMode, Severity, SourceKind, AGENT_CODEX,
};
use crate::scan::{frontmatter_block, has_path_scoping};
use crate::tokenizer::Tokenizer;
use std::collections::BTreeMap;
use std::path::PathBuf;

#[allow(clippy::too_many_arguments)]
fn make_finding(
    rule_id: &str,
    title: &str,
    severity: Severity,
    cache_safety: CacheSafety,
    est_saving_tokens: usize,
    penalty_points: u32,
    asset: Option<&Asset>,
    target_path: PathBuf,
    message: String,
    remediation: String,
) -> Finding {
    Finding {
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        severity,
        cache_safety,
        est_saving_tokens,
        penalty_points,
        target_path,
        asset_id: asset.map(|a| a.id.clone()),
        message,
        remediation,
    }
}

/// Proportional token saving when bytes above `threshold` are removed.
fn excess_tokens(tokens: usize, size_bytes: u64, threshold_bytes: u64) -> usize {
    if size_bytes <= threshold_bytes || size_bytes == 0 {
        return 0;
    }
    let excess = size_bytes - threshold_bytes;
    (tokens as u128 * excess as u128).div_ceil(size_bytes as u128) as usize
}

/// `P-01`: rule file without `paths:`/`globs:` frontmatter and > 2 KiB.
pub fn check_p01(asset: &Asset, config: &Config) -> Option<Finding> {
    if asset.asset_type != AssetType::Rule || asset.load_mode != LoadMode::AlwaysOn {
        return None;
    }
    let content = asset.content.as_deref()?;
    let threshold = config.thresholds.p01_rule_min_bytes;
    if asset.size_bytes <= threshold || has_path_scoping(content) {
        return None;
    }
    Some(make_finding(
        "P-01",
        "Rule file missing paths:/globs: frontmatter",
        Severity::Warn,
        CacheSafety::SafeAnytime,
        asset.est_tokens,
        P01_PENALTY,
        Some(asset),
        asset.path.clone(),
        format!(
            "Rule '{}' is always-on ({} bytes > 2 KiB) because it has no `paths:`/`globs:` frontmatter, so it is injected into every prompt.",
            asset.name, asset.size_bytes
        ),
        "Add path scoping frontmatter so the rule loads on demand:\n---\npaths:\n  - \"src/**/*.rs\"\n---"
            .to_string(),
    ))
}

/// `P-02`: instruction file > 25 KiB.
pub fn check_p02(asset: &Asset, config: &Config) -> Option<Finding> {
    if asset.asset_type != AssetType::Instruction {
        return None;
    }
    let threshold = config.thresholds.p02_instruction_max_bytes;
    if asset.size_bytes <= threshold {
        return None;
    }
    let saving = excess_tokens(asset.est_tokens, asset.size_bytes, threshold);
    Some(make_finding(
        "P-02",
        "Instruction file exceeds 25 KiB",
        Severity::Warn,
        CacheSafety::SafeAnytime,
        saving,
        P02_PENALTY,
        Some(asset),
        asset.path.clone(),
        format!(
            "Always-on instruction '{}' is {} bytes (> {} bytes / 25 KiB) and costs ~{} estimated tokens on every turn.",
            asset.name, asset.size_bytes, threshold, asset.est_tokens
        ),
        "Move rarely-needed detail out of the always-on instruction into on-demand skills or rules with `paths:` so the file stays under 25 KiB (25600 bytes)."
            .to_string(),
    ))
}

/// `P-03`: Codex `AGENTS.md` > 32,768 bytes (silent truncation).
pub fn check_p03(asset: &Asset, config: &Config) -> Option<Finding> {
    if asset.agent != AGENT_CODEX
        || asset.asset_type != AssetType::Instruction
        || asset.name != "AGENTS.md"
    {
        return None;
    }
    let threshold = config.thresholds.p03_codex_truncation_bytes;
    if asset.size_bytes <= threshold {
        return None;
    }
    let dropped = asset.size_bytes - threshold;
    let saving = excess_tokens(asset.est_tokens, asset.size_bytes, threshold);
    Some(make_finding(
        "P-03",
        "Codex AGENTS.md exceeds 32 KiB silent truncation limit",
        Severity::Critical,
        CacheSafety::SafeAnytime,
        saving,
        P03_PENALTY,
        Some(asset),
        asset.path.clone(),
        format!(
            "Codex silently truncates AGENTS.md at 32 KiB ({} bytes); this AGENTS.md is {} bytes, so the last {} bytes are dropped without warning.",
            threshold, asset.size_bytes, dropped
        ),
        format!(
            "Split or trim AGENTS.md to <= {} bytes: `wc -c AGENTS.md` then move long procedures into `.codex/skills/<name>/SKILL.md`. Example: `head -c {} AGENTS.md > AGENTS.new && mv AGENTS.new AGENTS.md`.",
            threshold,
            threshold.saturating_sub(2_768)
        ),
    ))
}

/// Commands that typically emit risky or unbounded stdout from a hook.
pub const RISKY_HOOK_PATTERNS: &[&str] = &[
    "curl ", "wget ", "cat ", "printenv", "git diff", "git log", "find ", "ls -r", "npm test",
    "pytest",
];

/// Return the first risky hook pattern found (case-insensitive).
pub fn risky_hook_pattern(content: &str) -> Option<&'static str> {
    let lowered = content.to_lowercase();
    RISKY_HOOK_PATTERNS
        .iter()
        .copied()
        .find(|pattern| lowered.contains(pattern))
}

/// `P-04`: hook with risky/unbounded stdout pattern.
pub fn check_p04(asset: &Asset, _config: &Config) -> Option<Finding> {
    if asset.asset_type != AssetType::Hook {
        return None;
    }
    let content = asset.content.as_deref()?;
    let pattern = risky_hook_pattern(content)?;
    Some(make_finding(
        "P-04",
        "Hook emits risky or unbounded stdout",
        Severity::Warn,
        CacheSafety::SafeAnytime,
        0,
        P04_PENALTY,
        Some(asset),
        asset.path.clone(),
        format!(
            "Hook '{}' uses `{}`, which can dump unbounded or sensitive output into the model context.",
            asset.name, pattern
        ),
        "Bound hook output and avoid dumping files or environment variables, e.g. pipe through `head -c 4000`."
            .to_string(),
    ))
}

/// `P-05`: oversized MCP server (> 10,000 tokens, Critical) or MCP share
/// above 50% of the always-on prefix (Warn). Always tagged
/// `session_boundary_only`.
pub fn check_p05(assets: &[Asset], total_always_on_tokens: usize, config: &Config) -> Vec<Finding> {
    let mcp_assets: Vec<&Asset> = assets
        .iter()
        .filter(|asset| asset.asset_type == AssetType::McpServer && asset.enabled)
        .collect();
    if mcp_assets.is_empty() {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let mut mcp_total = 0usize;
    let mut any_critical = false;
    for asset in &mcp_assets {
        mcp_total = mcp_total.saturating_add(asset.est_tokens);
        if asset.est_tokens > config.thresholds.p05_mcp_server_tokens {
            any_critical = true;
            let name = asset
                .mcp
                .as_ref()
                .map(|mcp| mcp.name.as_str())
                .unwrap_or(asset.name.as_str());
            let saving = asset
                .est_tokens
                .saturating_sub(config.thresholds.p05_mcp_server_target_tokens);
            findings.push(make_finding(
                "P-05",
                "MCP server cost too high",
                Severity::Critical,
                CacheSafety::SessionBoundaryOnly,
                saving,
                P05_PENALTY_CRITICAL,
                Some(asset),
                asset.path.clone(),
                format!(
                    "MCP server '{}' is estimated at {} tokens of always-on tool definitions (> {}). Toggling MCP mid-session can invalidate the prompt cache (~25x cost spike: cache hit 0.05x vs write 1.25x).",
                    name, asset.est_tokens, config.thresholds.p05_mcp_server_tokens
                ),
                format!(
                    "Change at a session boundary only: disable or trim '{}' (e.g. `claude mcp remove '{}'` or remove it from the MCP config) and keep each server under {} tokens.",
                    name, name, config.thresholds.p05_mcp_server_tokens
                ),
            ));
        }
    }

    if !any_critical && mcp_total > 0 && total_always_on_tokens > 0 {
        let over = (mcp_total as u128 * 100)
            > (total_always_on_tokens as u128 * config.thresholds.p05_mcp_share_percent as u128);
        if over {
            let largest = mcp_assets
                .iter()
                .copied()
                .max_by(|a, b| {
                    a.est_tokens
                        .cmp(&b.est_tokens)
                        .then_with(|| a.path.cmp(&b.path))
                        .then_with(|| a.name.cmp(&b.name))
                })
                .expect("mcp_assets is non-empty");
            let share = mcp_total as f64 * 100.0 / total_always_on_tokens as f64;
            let saving = mcp_total.saturating_sub(total_always_on_tokens / 2);
            findings.push(make_finding(
                "P-05",
                "MCP share of fixed prefix too high",
                Severity::Warn,
                CacheSafety::SessionBoundaryOnly,
                saving,
                P05_PENALTY_WARN,
                Some(largest),
                largest.path.clone(),
                format!(
                    "MCP servers account for {} of {} always-on tokens ({:.1}% > {}%). Toggling MCP mid-session can invalidate the prompt cache (~25x cost spike: cache hit 0.05x vs write 1.25x).",
                    mcp_total,
                    total_always_on_tokens,
                    share,
                    config.thresholds.p05_mcp_share_percent
                ),
                "Reduce MCP surface at a session boundary: disable servers you do not need for this session or trim their tool lists."
                    .to_string(),
            ));
        }
    }
    findings
}

/// Dynamic timestamp / UUID / session-id placeholders that change between
/// runs and invalidate the cache prefix.
pub const DYNAMIC_PATTERNS: &[&str] = &[
    "{{now}}",
    "{{timestamp}}",
    "{{current_time}}",
    "{{date}}",
    "{{time}}",
    "{{uuid}}",
    "{{session_id}}",
    "{{sessionid}}",
    "<current_date>",
    "<current_time>",
    "<timestamp>",
    "<uuid>",
    "$(date",
    "$(uuidgen",
    "date +%",
    "`date`",
    "uuidgen",
    "datetime.now",
    "date.today()",
    "new date()",
    "date.now()",
    "strftime",
    "current_timestamp",
    "session_id",
    "session-id",
    "%y-%m-%d",
];

/// Return all dynamic placeholder patterns found (case-insensitive).
pub fn detect_dynamic_patterns(content: &str) -> Vec<&'static str> {
    let lowered = content.to_lowercase();
    DYNAMIC_PATTERNS
        .iter()
        .copied()
        .filter(|pattern| lowered.contains(pattern))
        .collect()
}

/// `P-06`: dynamic timestamp/UUID/session-id pattern in always-on
/// instructions (instruction files and always-on rules).
pub fn check_p06(asset: &Asset, _config: &Config) -> Option<Finding> {
    if asset.load_mode != LoadMode::AlwaysOn
        || !matches!(asset.asset_type, AssetType::Instruction | AssetType::Rule)
    {
        return None;
    }
    let content = asset.content.as_deref()?;
    let matches = detect_dynamic_patterns(content);
    let first = *matches.first()?;
    Some(make_finding(
        "P-06",
        "Dynamic timestamp/UUID/session ID in always-on instructions",
        Severity::Critical,
        CacheSafety::SafeAnytime,
        asset.est_tokens,
        P06_PENALTY,
        Some(asset),
        asset.path.clone(),
        format!(
            "Always-on '{}' contains dynamic placeholder `{}` ({} match(es)); content that changes between sessions/turns invalidates the prompt cache prefix.",
            asset.name,
            first,
            matches.len()
        ),
        format!(
            "Replace `{first}` with a static value or move the dynamic value out of always-on instructions (e.g. into a hook or an on-demand command)."
        ),
    ))
}

/// `P-07`: bloated `MEMORY.md` (> 8 KiB Info, > 16 KiB Warn).
pub fn check_p07(asset: &Asset, config: &Config) -> Option<Finding> {
    if asset.asset_type != AssetType::Memory || asset.name != "MEMORY.md" {
        return None;
    }
    let threshold = config.thresholds.p07_memory_max_bytes;
    if asset.size_bytes <= threshold {
        return None;
    }
    let (severity, penalty) = if asset.size_bytes > config.thresholds.p07_memory_warn_bytes {
        (Severity::Warn, P07_PENALTY_WARN)
    } else {
        (Severity::Info, P07_PENALTY_INFO)
    };
    let saving = excess_tokens(asset.est_tokens, asset.size_bytes, threshold);
    Some(make_finding(
        "P-07",
        "Bloated MEMORY.md",
        severity,
        CacheSafety::SafeAnytime,
        saving,
        penalty,
        Some(asset),
        asset.path.clone(),
        format!(
            "MEMORY.md is {} bytes (> {} bytes / 8 KiB) and costs ~{} estimated tokens on every turn.",
            asset.size_bytes, threshold, asset.est_tokens
        ),
        "Trim MEMORY.md to an index under 8 KiB (8192 bytes) and move details into on-demand memory notes."
            .to_string(),
    ))
}

/// `P-08`: identical regular-file content across two or more agents. Flags
/// each non-canonical copy.
pub fn check_p08(assets: &[Asset], _config: &Config) -> Vec<Finding> {
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, asset) in assets.iter().enumerate() {
        if asset.source == SourceKind::Regular {
            if let Some(sha) = &asset.sha256 {
                groups.entry(sha.clone()).or_default().push(index);
            }
        }
    }
    let mut findings = Vec::new();
    for (sha, mut indices) in groups {
        indices.sort_by(|&a, &b| {
            assets[a]
                .agent
                .cmp(&assets[b].agent)
                .then_with(|| assets[a].path.cmp(&assets[b].path))
                .then_with(|| assets[a].name.cmp(&assets[b].name))
                .then_with(|| assets[a].id.cmp(&assets[b].id))
        });
        let mut agents: Vec<&str> = indices.iter().map(|&i| assets[i].agent.as_str()).collect();
        agents.sort_unstable();
        agents.dedup();
        if agents.len() < 2 {
            continue;
        }
        let canonical = &assets[indices[0]];
        let short = sha.get(..12).unwrap_or(sha.as_str());
        for &index in &indices[1..] {
            let duplicate = &assets[index];
            findings.push(make_finding(
                "P-08",
                "Cross-agent duplicate content",
                Severity::Warn,
                CacheSafety::SafeAnytime,
                duplicate.est_tokens,
                P08_PENALTY,
                Some(duplicate),
                duplicate.path.clone(),
                format!(
                    "Identical content to the {} asset '{}' (sha256 {}...); the same file is duplicated across agents.",
                    canonical.agent, canonical.name, short
                ),
                "Keep one copy and reference it from the other agent (e.g. symlink or shared skill path) instead of duplicating the file."
                    .to_string(),
            ));
        }
    }
    findings
}

/// `P-09`: broken symlink.
pub fn check_p09(asset: &Asset, _config: &Config) -> Option<Finding> {
    if asset.source != SourceKind::BrokenSymlink {
        return None;
    }
    Some(make_finding(
        "P-09",
        "Broken symlink",
        Severity::Warn,
        CacheSafety::SafeAnytime,
        0,
        P09_PENALTY,
        Some(asset),
        asset.path.clone(),
        format!(
            "Broken symlink '{}' points to a missing target; agents may silently skip this asset.",
            asset.name
        ),
        "Repoint or remove the symlink: `ln -sfn <existing-target> <link-path>`.".to_string(),
    ))
}

/// Parse the `description` value from YAML-ish frontmatter.
pub fn parse_skill_description(content: &str) -> Option<String> {
    let block = frontmatter_block(content)?;
    let lines: Vec<&str> = block.lines().collect();
    let mut index = 0;
    while index < lines.len() {
        let trimmed = lines[index].trim_start();
        if let Some(rest) = trimmed.strip_prefix("description:") {
            let value = rest.trim();
            if value.starts_with('|') || value.starts_with('>') {
                let mut parts: Vec<&str> = Vec::new();
                index += 1;
                while index < lines.len() {
                    let line = lines[index];
                    if line.trim().is_empty() || line.starts_with(' ') || line.starts_with('\t') {
                        parts.push(line.trim());
                        index += 1;
                    } else {
                        break;
                    }
                }
                let joined = parts.join(" ");
                let joined = joined.trim();
                if joined.is_empty() {
                    return None;
                }
                return Some(unquote(joined));
            }
            if value.is_empty() {
                return None;
            }
            return Some(unquote(value));
        }
        index += 1;
    }
    None
}

fn unquote(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

/// `P-10`: skill frontmatter `description` > 500 tokens.
pub fn check_p10(asset: &Asset, tokenizer: &dyn Tokenizer, config: &Config) -> Option<Finding> {
    if asset.asset_type != AssetType::Skill {
        return None;
    }
    let content = asset.content.as_deref()?;
    let description = parse_skill_description(content)?;
    let tokens = tokenizer.count(&description);
    if tokens <= config.thresholds.p10_skill_description_tokens {
        return None;
    }
    Some(make_finding(
        "P-10",
        "Skill description exceeds 500 tokens",
        Severity::Info,
        CacheSafety::SafeAnytime,
        tokens.saturating_sub(config.thresholds.p10_skill_description_tokens),
        P10_PENALTY,
        Some(asset),
        asset.path.clone(),
        format!(
            "Skill '{}' frontmatter description is ~{} tokens (> {}); skill descriptions are loaded to route skills.",
            asset.name, tokens, config.thresholds.p10_skill_description_tokens
        ),
        "Shorten the skill description to <= 500 tokens (aim for one or two sentences).".to_string(),
    ))
}
