//! Basic adapter for Antigravity (`~/.gemini/antigravity/`,
//! `~/.agents/skills/`).

use super::{
    scan_claude_mcp_json, scan_rules_dir, scan_skills_dir, sorted_entries, AgentAdapter,
    ScanCollector, ScanContext, ScanDepth,
};
use crate::model::{AssetType, LoadMode, ScanOutput, AGENT_ANTIGRAVITY};

/// Adapter for Antigravity assets (basic coverage).
pub struct AntigravityAdapter;

impl AgentAdapter for AntigravityAdapter {
    fn id(&self) -> &'static str {
        AGENT_ANTIGRAVITY
    }

    fn depth(&self) -> ScanDepth {
        ScanDepth::Basic
    }

    fn scan(&self, ctx: &ScanContext) -> ScanOutput {
        let mut collector = ScanCollector::new(AGENT_ANTIGRAVITY);
        let root = ctx.home.join(".gemini").join("antigravity");

        // Root-level instruction files (`GEMINI.md`, `AGENTS.md`, ...).
        if let Ok(entries) = sorted_entries(&root) {
            for entry in entries {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".md") {
                    collector.add_file(&path, AssetType::Instruction, &name, LoadMode::AlwaysOn);
                }
            }
        }
        scan_rules_dir(&root.join("rules"), &mut collector);
        scan_skills_dir(&root.join("skills"), &mut collector);
        scan_claude_mcp_json(
            &root.join("mcp_config.json"),
            "mcp_config.json",
            &mut collector,
        );

        // Shared skills directory (`~/.agents/skills/`).
        scan_skills_dir(&ctx.home.join(".agents").join("skills"), &mut collector);

        collector.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{scan_all, ScanDepth};

    #[test]
    fn adapter_metadata() {
        let adapter = AntigravityAdapter;
        assert_eq!(adapter.id(), "antigravity");
        assert_eq!(adapter.depth(), ScanDepth::Basic);
    }

    #[test]
    fn basic_scan_of_empty_home_is_clean() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ctx = ScanContext::new(
            tmp.path().to_path_buf(),
            tmp.path().join("cwd"),
            false,
            Some(vec!["antigravity".to_string()]),
        );
        let out = scan_all(&ctx).expect("scan should succeed");
        assert!(out.assets.is_empty());
        assert!(out.warnings.is_empty());
        assert!(!out.partial);
    }

    #[test]
    fn basic_scan_discovers_instruction_rules_skills_and_mcp() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join(".gemini/antigravity");
        std::fs::create_dir_all(root.join("rules")).unwrap();
        std::fs::create_dir_all(root.join("skills/demo")).unwrap();
        std::fs::create_dir_all(tmp.path().join(".agents/skills/shared")).unwrap();
        std::fs::write(root.join("GEMINI.md"), "# Gemini\n").unwrap();
        std::fs::write(root.join("rules/style.md"), "# Style\n").unwrap();
        std::fs::write(root.join("skills/demo/SKILL.md"), "# Demo\n").unwrap();
        std::fs::write(
            tmp.path().join(".agents/skills/shared/SKILL.md"),
            "# Shared\n",
        )
        .unwrap();
        std::fs::write(
            root.join("mcp_config.json"),
            r#"{"mcpServers":{"demo":{"command":"node","args":["a.js"]}}}"#,
        )
        .unwrap();
        let ctx = ScanContext::new(
            tmp.path().to_path_buf(),
            tmp.path().join("cwd"),
            false,
            Some(vec!["antigravity".to_string()]),
        );
        let out = scan_all(&ctx).expect("scan should succeed");
        let types: Vec<AssetType> = out.assets.iter().map(|a| a.asset_type).collect();
        assert!(types.contains(&AssetType::Instruction));
        assert!(types.contains(&AssetType::Rule));
        assert!(types.contains(&AssetType::Skill));
        assert!(types.contains(&AssetType::McpServer));
        assert!(types.contains(&AssetType::Config));
    }
}
