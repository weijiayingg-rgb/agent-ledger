//! Deep adapter for Claude Code (`~/.claude/`, `~/.claude.json`, project
//! `CLAUDE.md`, `.claude/rules/`, `.mcp.json`, skills, memory, hooks, agents,
//! commands and output styles).

use super::{
    scan_claude_mcp_json, scan_hooks_dir, scan_md_dir, scan_memory_dir, scan_project_memory,
    scan_rules_dir, scan_settings_hooks, scan_skills_dir, AgentAdapter, ScanCollector, ScanContext,
    ScanDepth,
};
use crate::model::{AssetType, LoadMode, ScanOutput, AGENT_CLAUDE_CODE};

/// Adapter for Claude Code assets.
pub struct ClaudeCodeAdapter;

impl AgentAdapter for ClaudeCodeAdapter {
    fn id(&self) -> &'static str {
        AGENT_CLAUDE_CODE
    }

    fn depth(&self) -> ScanDepth {
        ScanDepth::Deep
    }

    fn scan(&self, ctx: &ScanContext) -> ScanOutput {
        let mut collector = ScanCollector::new(AGENT_CLAUDE_CODE);
        let base = ctx.home.join(".claude");

        // Global (`~/.claude/` and `~/.claude.json`).
        collector.add_file(
            &base.join("CLAUDE.md"),
            AssetType::Instruction,
            "CLAUDE.md",
            LoadMode::AlwaysOn,
        );
        scan_rules_dir(&base.join("rules"), &mut collector);
        scan_settings_hooks(&base.join("settings.json"), &mut collector);
        scan_settings_hooks(&base.join("settings.local.json"), &mut collector);
        scan_hooks_dir(&base.join("hooks"), &mut collector);
        scan_project_memory(&base.join("projects"), &mut collector);
        scan_memory_dir(&base.join("memory"), &mut collector);
        scan_skills_dir(&base.join("skills"), &mut collector);
        scan_md_dir(
            &base.join("output-styles"),
            AssetType::OutputStyle,
            &mut collector,
        );
        scan_md_dir(&base.join("agents"), AssetType::Agent, &mut collector);
        scan_md_dir(&base.join("commands"), AssetType::Command, &mut collector);
        scan_claude_mcp_json(
            &ctx.home.join(".claude.json"),
            ".claude.json",
            &mut collector,
        );

        // Project (`<cwd>`).
        if !ctx.global_only {
            let project = &ctx.cwd;
            let project_claude = project.join(".claude");
            collector.add_file(
                &project.join("CLAUDE.md"),
                AssetType::Instruction,
                "CLAUDE.md",
                LoadMode::AlwaysOn,
            );
            scan_rules_dir(&project_claude.join("rules"), &mut collector);
            scan_settings_hooks(&project_claude.join("settings.json"), &mut collector);
            scan_settings_hooks(&project_claude.join("settings.local.json"), &mut collector);
            scan_hooks_dir(&project_claude.join("hooks"), &mut collector);
            scan_skills_dir(&project_claude.join("skills"), &mut collector);
            scan_md_dir(
                &project_claude.join("output-styles"),
                AssetType::OutputStyle,
                &mut collector,
            );
            scan_md_dir(
                &project_claude.join("agents"),
                AssetType::Agent,
                &mut collector,
            );
            scan_md_dir(
                &project_claude.join("commands"),
                AssetType::Command,
                &mut collector,
            );
            scan_claude_mcp_json(&project.join(".mcp.json"), ".mcp.json", &mut collector);
        }

        collector.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{scan_all, ScanDepth};
    use std::path::PathBuf;

    fn fixture_root(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name)
    }

    #[test]
    fn adapter_metadata() {
        let adapter = ClaudeCodeAdapter;
        assert_eq!(adapter.id(), "claude_code");
        assert_eq!(adapter.depth(), ScanDepth::Deep);
    }

    #[test]
    fn deep_scan_discovers_claude_assets() {
        let root = fixture_root("claude_basic");
        let ctx = ScanContext::new(
            root.join("home"),
            root.join("cwd"),
            false,
            Some(vec!["claude_code".to_string()]),
        );
        let out = scan_all(&ctx).expect("scan should succeed");
        let kinds: Vec<AssetType> = out.assets.iter().map(|a| a.asset_type).collect();
        for expected in [
            AssetType::Instruction,
            AssetType::Rule,
            AssetType::McpServer,
            AssetType::Skill,
            AssetType::Memory,
            AssetType::Hook,
            AssetType::OutputStyle,
            AssetType::Agent,
            AssetType::Command,
            AssetType::Config,
        ] {
            assert!(kinds.contains(&expected), "missing {expected:?}");
        }
        assert!(out.assets.iter().all(|a| a.agent == "claude_code"));
    }
}
