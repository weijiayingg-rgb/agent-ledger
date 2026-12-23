//! Basic adapter for Cursor (`~/.cursor/`, `<cwd>/.cursor/rules/`).

use super::{
    scan_claude_mcp_json, scan_cursor_rules_dir, scan_skills_dir, AgentAdapter, ScanCollector,
    ScanContext, ScanDepth,
};
use crate::model::{AssetType, LoadMode, ScanOutput, AGENT_CURSOR};

/// Adapter for Cursor assets (basic coverage).
pub struct CursorAdapter;

impl AgentAdapter for CursorAdapter {
    fn id(&self) -> &'static str {
        AGENT_CURSOR
    }

    fn depth(&self) -> ScanDepth {
        ScanDepth::Basic
    }

    fn scan(&self, ctx: &ScanContext) -> ScanOutput {
        let mut collector = ScanCollector::new(AGENT_CURSOR);
        let base = ctx.home.join(".cursor");

        // Global (`~/.cursor/`).
        scan_cursor_rules_dir(&base.join("rules"), &mut collector);
        scan_skills_dir(&base.join("skills"), &mut collector);
        scan_claude_mcp_json(&base.join("mcp.json"), "mcp.json", &mut collector);

        // Project (`<cwd>`).
        if !ctx.global_only {
            collector.add_file(
                &ctx.cwd.join(".cursorrules"),
                AssetType::Instruction,
                ".cursorrules",
                LoadMode::AlwaysOn,
            );
            scan_cursor_rules_dir(&ctx.cwd.join(".cursor").join("rules"), &mut collector);
            scan_claude_mcp_json(
                &ctx.cwd.join(".cursor").join("mcp.json"),
                "mcp.json",
                &mut collector,
            );
        }

        collector.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{scan_all, ScanDepth};
    use std::path::PathBuf;

    #[test]
    fn adapter_metadata() {
        let adapter = CursorAdapter;
        assert_eq!(adapter.id(), "cursor");
        assert_eq!(adapter.depth(), ScanDepth::Basic);
    }

    #[test]
    fn basic_scan_discovers_project_rules_and_legacy_rules_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cwd = tmp.path().join("cwd");
        std::fs::create_dir_all(cwd.join(".cursor/rules")).unwrap();
        std::fs::write(cwd.join(".cursorrules"), "Always be concise.\n").unwrap();
        std::fs::write(
            cwd.join(".cursor/rules/scoped.mdc"),
            "---\nglobs:\n  - \"src/**\"\n---\n# Scoped\n",
        )
        .unwrap();
        std::fs::write(cwd.join(".cursor/rules/global.mdc"), "# Global\n").unwrap();
        let ctx = ScanContext::new(
            tmp.path().to_path_buf(),
            cwd,
            false,
            Some(vec!["cursor".to_string()]),
        );
        let out = scan_all(&ctx).expect("scan should succeed");
        let rules: Vec<&crate::model::Asset> = out
            .assets
            .iter()
            .filter(|a| a.asset_type == AssetType::Rule)
            .collect();
        assert_eq!(rules.len(), 2);
        let scoped = rules.iter().find(|a| a.name == "scoped.mdc").unwrap();
        assert_eq!(scoped.load_mode, LoadMode::OnDemand);
        let global = rules.iter().find(|a| a.name == "global.mdc").unwrap();
        assert_eq!(global.load_mode, LoadMode::AlwaysOn);
        assert!(out
            .assets
            .iter()
            .any(|a| a.asset_type == AssetType::Instruction && a.name == ".cursorrules"));
    }

    #[test]
    fn global_only_skips_project_assets() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/claude_basic");
        let ctx = ScanContext::new(
            fixture.join("home"),
            fixture.join("cwd"),
            true,
            Some(vec!["cursor".to_string()]),
        );
        let out = scan_all(&ctx).expect("scan should succeed");
        assert!(!out
            .assets
            .iter()
            .any(|a| a.path.starts_with(fixture.join("cwd"))));
    }
}
