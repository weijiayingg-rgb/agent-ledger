//! Deep adapter for Codex (`~/.codex/`, project `AGENTS.md`, `config.toml`,
//! skills).

use super::{
    scan_codex_config, scan_skills_dir, AgentAdapter, ScanCollector, ScanContext, ScanDepth,
};
use crate::model::{AssetType, LoadMode, ScanOutput, AGENT_CODEX};

/// Adapter for Codex assets.
pub struct CodexAdapter;

impl AgentAdapter for CodexAdapter {
    fn id(&self) -> &'static str {
        AGENT_CODEX
    }

    fn depth(&self) -> ScanDepth {
        ScanDepth::Deep
    }

    fn scan(&self, ctx: &ScanContext) -> ScanOutput {
        let mut collector = ScanCollector::new(AGENT_CODEX);
        let base = ctx.home.join(".codex");

        // Global (`~/.codex/`).
        collector.add_file(
            &base.join("AGENTS.md"),
            AssetType::Instruction,
            "AGENTS.md",
            LoadMode::AlwaysOn,
        );
        scan_codex_config(&base.join("config.toml"), &mut collector);
        scan_skills_dir(&base.join("skills"), &mut collector);

        // Project (`<cwd>`).
        if !ctx.global_only {
            collector.add_file(
                &ctx.cwd.join("AGENTS.md"),
                AssetType::Instruction,
                "AGENTS.md",
                LoadMode::AlwaysOn,
            );
            scan_skills_dir(&ctx.cwd.join(".codex").join("skills"), &mut collector);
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
        let adapter = CodexAdapter;
        assert_eq!(adapter.id(), "codex");
        assert_eq!(adapter.depth(), ScanDepth::Deep);
    }

    #[test]
    fn codex_scan_reads_agents_config_and_skills() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/claude_basic");
        let ctx = ScanContext::new(
            root.join("home"),
            root.join("cwd"),
            false,
            Some(vec!["codex".to_string()]),
        );
        let out = scan_all(&ctx).expect("scan should succeed");
        let names: Vec<(&str, AssetType)> = out
            .assets
            .iter()
            .map(|a| (a.name.as_str(), a.asset_type))
            .collect();
        assert!(names.contains(&("AGENTS.md", AssetType::Instruction)));
        assert!(names.contains(&("config.toml", AssetType::Config)));
        assert!(names.contains(&("codex-demo", AssetType::McpServer)));
        assert!(names.contains(&("codex-skill", AssetType::Skill)));
    }
}
