//! Integration tests for read-only asset scanning (milestone M1).

use agent_ledger::model::{Asset, AssetType, SourceKind, AGENT_CLAUDE_CODE, AGENT_CODEX};
use agent_ledger::scan::{scan_all, ScanContext};
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn scan_fixture(name: &str, agents: Option<Vec<String>>) -> agent_ledger::model::ScanOutput {
    let root = fixture(name);
    let ctx = ScanContext::new(root.join("home"), root.join("cwd"), false, agents);
    scan_all(&ctx).expect("scan should succeed")
}

fn find_asset(assets: &[Asset], predicate: impl Fn(&Asset) -> bool) -> Vec<&Asset> {
    assets.iter().filter(|a| predicate(a)).collect()
}

#[test]
fn deep_scan_covers_claude_and_codex_fixture_without_modifying_files() {
    let root = fixture("claude_basic");
    let before = snapshot_tree(&root);
    let out = scan_fixture("claude_basic", None);
    let after = snapshot_tree(&root);
    assert_eq!(before, after, "scan must not modify any fixture file");

    // Claude Code assets.
    assert!(out.assets.iter().any(|a| a.agent == AGENT_CLAUDE_CODE
        && a.asset_type == AssetType::Instruction
        && a.name == "CLAUDE.md"));
    assert!(out
        .assets
        .iter()
        .any(|a| a.agent == AGENT_CLAUDE_CODE && a.asset_type == AssetType::Rule));
    assert!(out.assets.iter().any(|a| a.agent == AGENT_CLAUDE_CODE
        && a.asset_type == AssetType::McpServer
        && a.name == "filesystem-demo"));
    assert!(out.assets.iter().any(|a| a.agent == AGENT_CLAUDE_CODE
        && a.asset_type == AssetType::McpServer
        && a.name == "docs-search"));
    assert!(out.assets.iter().any(|a| a.agent == AGENT_CLAUDE_CODE
        && a.asset_type == AssetType::Skill
        && a.name == "my-skill"));
    assert!(out.assets.iter().any(|a| a.agent == AGENT_CLAUDE_CODE
        && a.asset_type == AssetType::Memory
        && a.name == "MEMORY.md"));
    assert!(out.assets.iter().any(|a| a.agent == AGENT_CLAUDE_CODE
        && a.asset_type == AssetType::Hook
        && a.name == "format.sh"));
    assert!(out
        .assets
        .iter()
        .any(|a| a.agent == AGENT_CLAUDE_CODE && a.asset_type == AssetType::OutputStyle));
    assert!(out
        .assets
        .iter()
        .any(|a| a.agent == AGENT_CLAUDE_CODE && a.asset_type == AssetType::Agent));
    assert!(out
        .assets
        .iter()
        .any(|a| a.agent == AGENT_CLAUDE_CODE && a.asset_type == AssetType::Command));

    // Codex assets.
    assert!(out.assets.iter().any(|a| a.agent == AGENT_CODEX
        && a.asset_type == AssetType::Instruction
        && a.name == "AGENTS.md"));
    assert!(out.assets.iter().any(|a| a.agent == AGENT_CODEX
        && a.asset_type == AssetType::McpServer
        && a.name == "codex-demo"));
    assert!(out.assets.iter().any(|a| a.agent == AGENT_CODEX
        && a.asset_type == AssetType::Skill
        && a.name == "codex-skill"));

    // Required fields are populated.
    for asset in &out.assets {
        assert!(!asset.id.is_empty());
        assert!(!asset.agent.is_empty());
        assert!(asset.path.is_absolute());
        assert!(
            asset.sha256.is_some()
                || asset.asset_type == AssetType::McpServer
                || asset.name.starts_with("hook:")
        );
    }
    // Non-credential sources are regular files.
    assert!(out.assets.iter().all(|a| a.source == SourceKind::Regular));
}

#[test]
fn credential_files_are_never_read_or_included() {
    let out = scan_fixture("claude_basic", None);
    let serialized = serde_json::to_string(&out.assets).expect("serialize assets");
    let warnings = serde_json::to_string(&out.warnings).expect("serialize warnings");

    for sentinel in [
        "FIXTURE_SECRET_SENTINEL_DO_NOT_READ_CLAUDE_BASIC",
        "FIXTURE_SECRET_SENTINEL_DO_NOT_READ_ENV_FILE",
        "FIXTURE_SECRET_SENTINEL_DO_NOT_READ_CREDENTIALS",
    ] {
        assert!(
            !serialized.contains(sentinel),
            "sentinel leaked: {sentinel}"
        );
        assert!(!warnings.contains(sentinel), "sentinel leaked: {sentinel}");
    }
    assert!(out
        .assets
        .iter()
        .all(|a| !a.path.to_string_lossy().contains("token-config.md")));
    assert!(out
        .assets
        .iter()
        .all(|a| !a.path.to_string_lossy().ends_with(".env")));
    assert!(out
        .assets
        .iter()
        .all(|a| !a.path.to_string_lossy().ends_with("credentials.json")));
    assert!(out
        .warnings
        .iter()
        .any(|w| w.kind == "credential_skipped" && w.path.is_none()));
}

#[cfg(unix)]
#[test]
fn credential_file_is_skipped_before_open() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let rules = tmp.path().join(".claude/rules");
    std::fs::create_dir_all(&rules).unwrap();
    let secret = rules.join("token-secret.md");
    std::fs::write(&secret, "SENTINEL_NEVER_READ").unwrap();
    // If the scanner tried to open this file it would record a read_error.
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();

    let ctx = ScanContext::new(
        tmp.path().to_path_buf(),
        tmp.path().join("cwd"),
        false,
        Some(vec!["claude_code".to_string()]),
    );
    let out = scan_all(&ctx).expect("scan should succeed");
    assert!(out.assets.is_empty());
    assert!(!out.warnings.iter().any(|w| w.kind == "read_error"));
    assert!(out.warnings.iter().any(|w| w.kind == "credential_skipped"));

    // Restore permissions so the tempdir can be cleaned up on all platforms.
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
}

#[cfg(unix)]
#[test]
fn broken_symlinks_are_flagged_and_scan_continues() {
    let out = scan_fixture("broken_symlinks", None);
    let broken = find_asset(&out.assets, |a| a.source == SourceKind::BrokenSymlink);
    let names: Vec<&str> = broken.iter().map(|a| a.name.as_str()).collect();
    assert!(names.contains(&"broken-rule.md"), "got {names:?}");
    assert!(names.contains(&"broken-skill"), "got {names:?}");
    assert!(names.contains(&"broken-codex-skill"), "got {names:?}");
    assert!(broken
        .iter()
        .all(|a| a.sha256.is_none() && a.size_bytes == 0 && a.est_tokens == 0));
    // Remaining assets still scanned.
    assert!(out
        .assets
        .iter()
        .any(|a| a.name == "CLAUDE.md" && a.source == SourceKind::Regular));
    assert!(out.warnings.is_empty());
    assert!(!out.partial);
}

#[test]
fn identical_files_across_agents_are_flagged_as_duplicates() {
    let out = scan_fixture("duplicate_assets", None);
    let copies = find_asset(&out.assets, |a| a.name == "shared-skill");
    assert_eq!(copies.len(), 2, "expected two shared-skill assets");
    assert_eq!(copies[0].sha256, copies[1].sha256);
    assert!(copies[0].sha256.is_some());
    assert!(copies.iter().all(|a| a.duplicate));
    let agents: Vec<&str> = copies.iter().map(|a| a.agent.as_str()).collect();
    assert!(agents.contains(&AGENT_CLAUDE_CODE));
    assert!(agents.contains(&AGENT_CODEX));
}

#[test]
fn same_content_twice_in_one_agent_is_not_cross_agent_duplicate() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let skills = tmp.path().join(".claude/skills");
    std::fs::create_dir_all(skills.join("a")).unwrap();
    std::fs::create_dir_all(skills.join("b")).unwrap();
    let content = "# Same\n";
    std::fs::write(skills.join("a/SKILL.md"), content).unwrap();
    std::fs::write(skills.join("b/SKILL.md"), content).unwrap();
    let ctx = ScanContext::new(
        tmp.path().to_path_buf(),
        tmp.path().join("cwd"),
        false,
        Some(vec!["claude_code".to_string()]),
    );
    let out = scan_all(&ctx).expect("scan should succeed");
    assert_eq!(out.assets.len(), 2);
    assert!(out.assets.iter().all(|a| !a.duplicate));
}

#[test]
fn malformed_and_non_utf8_files_degrade_to_partial_warnings() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let cwd = tmp.path().join("cwd");
    std::fs::create_dir_all(home.join(".claude/agents")).unwrap();
    std::fs::create_dir_all(home.join(".claude/rules")).unwrap();
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    std::fs::create_dir_all(&cwd).unwrap();
    std::fs::write(home.join(".claude.json"), "{ not-json").unwrap();
    std::fs::write(home.join(".codex/config.toml"), "[[[ not-toml").unwrap();
    std::fs::write(
        home.join(".claude/agents/binary.md"),
        [0xff, 0xfe, 0x00, 0x80],
    )
    .unwrap();
    std::fs::write(home.join(".claude/rules/valid.md"), "# Valid rule\n").unwrap();
    std::fs::write(cwd.join("CLAUDE.md"), "# Valid instruction\n").unwrap();

    let ctx = ScanContext::new(
        home.clone(),
        cwd.clone(),
        false,
        Some(vec!["claude_code".to_string(), "codex".to_string()]),
    );
    let out = scan_all(&ctx).expect("scan should succeed");
    assert!(out.partial);
    let kinds: Vec<&str> = out.warnings.iter().map(|w| w.kind.as_str()).collect();
    assert!(kinds.contains(&"malformed_json"), "warnings: {kinds:?}");
    assert!(kinds.contains(&"malformed_toml"), "warnings: {kinds:?}");
    assert!(kinds.contains(&"invalid_utf8"), "warnings: {kinds:?}");
    assert!(out.partial_agents.contains(&"claude_code".to_string()));
    assert!(out.partial_agents.contains(&"codex".to_string()));

    // Valid assets are still emitted; the non-UTF-8 file is recorded without content.
    assert!(out.assets.iter().any(|a| a.name == "CLAUDE.md"));
    assert!(out.assets.iter().any(|a| a.name == "valid.md"));
    let binary = out
        .assets
        .iter()
        .find(|a| a.name == "binary.md")
        .expect("non-utf8 asset recorded");
    assert!(binary.content.is_none());
    assert!(binary.sha256.is_some());
}

#[cfg(unix)]
#[test]
fn permission_errors_are_partial_warnings() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let rules = tmp.path().join(".claude/rules");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(rules.join("hidden.md"), "# Hidden\n").unwrap();
    std::fs::set_permissions(&rules, std::fs::Permissions::from_mode(0o000)).unwrap();
    // Running as root bypasses permission checks; skip in that case.
    if std::fs::read_dir(&rules).is_ok() {
        std::fs::set_permissions(&rules, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    let ctx = ScanContext::new(
        tmp.path().to_path_buf(),
        tmp.path().join("cwd"),
        false,
        Some(vec!["claude_code".to_string()]),
    );
    let out = scan_all(&ctx).expect("scan should succeed");
    assert!(out.partial);
    assert!(out.warnings.iter().any(|w| w.kind == "read_dir_error"));

    std::fs::set_permissions(&rules, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn global_only_skips_project_assets() {
    let root = fixture("claude_basic");
    let ctx = ScanContext::new(root.join("home"), root.join("cwd"), true, None);
    let out = scan_all(&ctx).expect("scan should succeed");
    assert!(!out.assets.is_empty());
    let cwd = root.join("cwd");
    for asset in &out.assets {
        assert!(
            !asset.path.starts_with(&cwd),
            "project asset leaked with --global-only: {}",
            asset.path.display()
        );
    }
}

#[test]
fn agent_filter_and_unknown_agent() {
    let root = fixture("claude_basic");
    let ctx = ScanContext::new(
        root.join("home"),
        root.join("cwd"),
        false,
        Some(vec!["codex".to_string()]),
    );
    let out = scan_all(&ctx).expect("scan should succeed");
    assert!(!out.assets.is_empty());
    assert!(out.assets.iter().all(|a| a.agent == AGENT_CODEX));

    let bad = ScanContext::new(
        root.join("home"),
        root.join("cwd"),
        false,
        Some(vec!["nope".to_string()]),
    );
    let err = scan_all(&bad).expect_err("unknown agent should fail");
    assert!(err.contains("nope"));
}

/// Snapshot every fixture entry (path, size, mtime, content hash) to prove the
/// scan performs zero writes.
fn snapshot_tree(root: &Path) -> Vec<(PathBuf, u64, Option<String>, Option<String>)> {
    let mut entries = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(read_dir) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in read_dir.flatten() {
            let path = entry.path();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                let target = std::fs::read_link(&path)
                    .ok()
                    .map(|p| p.to_string_lossy().to_string());
                entries.push((path, 0, None, target));
            } else if meta.is_dir() {
                stack.push(path);
            } else {
                let content = std::fs::read(&path).ok();
                let hash = content.map(|bytes| agent_ledger::scan::sha256_hex(&bytes));
                let mtime = meta.modified().ok().map(agent_ledger::scan::format_time);
                entries.push((path, meta.len(), hash, mtime));
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
}
