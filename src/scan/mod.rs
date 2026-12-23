//! Read-only asset scanners for supported agents.
//!
//! Each adapter implements [`AgentAdapter`] and never writes to any scanned
//! directory. All filesystem errors are converted into non-fatal warnings and
//! the agent scan is marked as partial.

pub mod antigravity;
pub mod claude_code;
pub mod codex;
pub mod cursor;

use crate::model::{
    AgentSummary, Asset, AssetType, LoadMode, McpServerConfig, ScanOutput, ScanWarning, SourceKind,
    TokenSource, AGENT_ANTIGRAVITY, AGENT_CLAUDE_CODE, AGENT_CODEX, AGENT_CURSOR,
};
use crate::security;
use chrono::{DateTime, SecondsFormat, Utc};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Depth of an agent integration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanDepth {
    /// Full adapter scanning all known asset locations.
    Deep,
    /// Basic adapter covering the primary directories.
    Basic,
}

/// Context passed to every adapter.
#[derive(Debug, Clone)]
pub struct ScanContext {
    /// User home directory (injectable for tests).
    pub home: PathBuf,
    /// Project working directory (injectable for tests).
    pub cwd: PathBuf,
    /// When true, project-level (`<cwd>`) assets are skipped.
    pub global_only: bool,
    /// Optional agent filter (normalized ids, e.g. `claude_code`).
    pub agents: Option<Vec<String>>,
}

impl ScanContext {
    /// Build a context, converting `home` and `cwd` to absolute paths.
    pub fn new(
        home: PathBuf,
        cwd: PathBuf,
        global_only: bool,
        agents: Option<Vec<String>>,
    ) -> Self {
        Self {
            home: absolutize(home),
            cwd: absolutize(cwd),
            global_only,
            agents,
        }
    }
}

fn absolutize(path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(&path))
            .unwrap_or(path)
    }
}

/// Adapter interface implemented by each agent scanner.
pub trait AgentAdapter {
    /// Stable agent identifier.
    fn id(&self) -> &'static str;
    /// Adapter depth (`Deep` or `Basic`).
    fn depth(&self) -> ScanDepth;
    /// Perform a read-only scan and return assets plus non-fatal warnings.
    fn scan(&self, ctx: &ScanContext) -> ScanOutput;
}

/// Normalize a user-supplied agent name to a canonical adapter id.
pub fn normalize_agent_name(input: &str) -> Option<&'static str> {
    let normalized = input.trim().to_lowercase().replace('-', "_");
    match normalized.as_str() {
        "claude_code" | "claude" | "claudecode" | "claude_code_cli" => Some(AGENT_CLAUDE_CODE),
        "codex" | "codex_cli" => Some(AGENT_CODEX),
        "antigravity" => Some(AGENT_ANTIGRAVITY),
        "cursor" => Some(AGENT_CURSOR),
        _ => None,
    }
}

/// Scan all selected agents, aggregate results, flag duplicates and sort
/// deterministically.
pub fn scan_all(ctx: &ScanContext) -> Result<ScanOutput, String> {
    let selected = match &ctx.agents {
        Some(names) if !names.is_empty() => {
            let mut ids = Vec::new();
            for name in names {
                let Some(id) = normalize_agent_name(name) else {
                    return Err(format!(
                        "unknown agent '{name}'; expected one of claude_code, codex, antigravity, cursor"
                    ));
                };
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            Some(ids)
        }
        _ => None,
    };

    let adapters: Vec<Box<dyn AgentAdapter>> = vec![
        Box::new(claude_code::ClaudeCodeAdapter),
        Box::new(codex::CodexAdapter),
        Box::new(antigravity::AntigravityAdapter),
        Box::new(cursor::CursorAdapter),
    ];

    let mut assets: Vec<Asset> = Vec::new();
    let mut warnings: Vec<ScanWarning> = Vec::new();
    let mut partial_agents: Vec<String> = Vec::new();

    for adapter in adapters {
        if let Some(ids) = &selected {
            if !ids.contains(&adapter.id()) {
                continue;
            }
        }
        let output = adapter.scan(ctx);
        if output.partial && !partial_agents.iter().any(|id| id == adapter.id()) {
            partial_agents.push(adapter.id().to_string());
        }
        assets.extend(output.assets);
        warnings.extend(output.warnings);
    }

    assets.sort_by(|a, b| {
        a.agent
            .cmp(&b.agent)
            .then_with(|| a.asset_type.cmp(&b.asset_type))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });
    assets.dedup_by(|a, b| a.id == b.id);

    mark_duplicates(&mut assets);

    warnings.sort_by(|a, b| {
        a.agent
            .cmp(&b.agent)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.message.cmp(&b.message))
    });
    partial_agents.sort();

    Ok(ScanOutput {
        partial: !partial_agents.is_empty(),
        partial_agents,
        assets,
        warnings,
    })
}

/// Mark regular-file assets whose identical SHA-256 appears under two or more
/// distinct agents. Symlinks are excluded from duplicate detection.
pub fn mark_duplicates(assets: &mut [Asset]) {
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, asset) in assets.iter().enumerate() {
        if asset.source == SourceKind::Regular {
            if let Some(sha) = &asset.sha256 {
                groups.entry(sha.clone()).or_default().push(index);
            }
        }
    }
    for indices in groups.values() {
        let mut agents: Vec<&str> = indices.iter().map(|&i| assets[i].agent.as_str()).collect();
        agents.sort_unstable();
        agents.dedup();
        if agents.len() >= 2 {
            for &i in indices {
                assets[i].duplicate = true;
            }
        }
    }
}

/// Agent directory summary used by scan output.
pub fn summarize_by_agent(assets: &[Asset]) -> BTreeMap<String, AgentSummary> {
    let mut map: BTreeMap<String, AgentSummary> = BTreeMap::new();
    for asset in assets {
        let entry = map.entry(asset.agent.clone()).or_insert(AgentSummary {
            assets: 0,
            always_on_tokens: 0,
            total_tokens: 0,
        });
        entry.assets += 1;
        entry.total_tokens += asset.est_tokens;
        if asset.is_always_on() {
            entry.always_on_tokens += asset.est_tokens;
        }
    }
    map
}

/// Shared collector used by adapters to build assets and warnings.
pub struct ScanCollector {
    agent: &'static str,
    assets: Vec<Asset>,
    warnings: Vec<ScanWarning>,
    partial: bool,
}

impl ScanCollector {
    /// Create a collector for the given agent id.
    pub fn new(agent: &'static str) -> Self {
        Self {
            agent,
            assets: Vec::new(),
            warnings: Vec::new(),
            partial: false,
        }
    }

    /// Record a non-fatal warning and mark the scan partial.
    pub fn warn(&mut self, kind: &str, path: Option<&Path>, message: impl Into<String>) {
        self.warnings.push(ScanWarning {
            agent: self.agent.to_string(),
            path: path.map(Path::to_path_buf),
            kind: kind.to_string(),
            message: message.into(),
        });
        self.partial = true;
    }

    /// Record an informational non-fatal warning without marking the scan
    /// partial (used for intentional credential skips).
    pub fn note(&mut self, kind: &str, message: impl Into<String>) {
        self.warnings.push(ScanWarning {
            agent: self.agent.to_string(),
            path: None,
            kind: kind.to_string(),
            message: message.into(),
        });
    }

    /// Finalize into a [`ScanOutput`].
    pub fn finish(self) -> ScanOutput {
        ScanOutput {
            assets: self.assets,
            warnings: self.warnings,
            partial: self.partial,
            partial_agents: if self.partial {
                vec![self.agent.to_string()]
            } else {
                Vec::new()
            },
        }
    }

    /// Assets recorded so far (read-only access).
    pub fn assets(&self) -> &[Asset] {
        &self.assets
    }

    /// Skip a credential-like path without touching its bytes.
    fn skip_credential(&mut self) {
        self.note(
            "credential_skipped",
            "skipped a credential-like file matching the security deny-list",
        );
    }

    /// Add a file-backed asset, reading bytes only after credential checks.
    ///
    /// Returns the index of the new asset in the collector, or `None` when the
    /// file does not exist, is credential-like, or could not be read.
    pub fn add_file(
        &mut self,
        path: &Path,
        asset_type: AssetType,
        name: &str,
        load_mode: LoadMode,
    ) -> Option<usize> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
            Err(err) => {
                self.warn(
                    "metadata_error",
                    Some(path),
                    format!("cannot stat {}: {err}", path.display()),
                );
                return None;
            }
        };
        let mtime = meta.modified().ok().map(format_time);
        let file_type = meta.file_type();

        let (source, data_result) = if file_type.is_symlink() {
            match fs::metadata(path) {
                Err(_) => {
                    // Broken symlink: record metadata only, never abort scan.
                    if security::is_credential_path(path) {
                        self.skip_credential();
                        return None;
                    }
                    let asset = self.broken_asset(path, asset_type, name, load_mode, mtime);
                    self.assets.push(asset);
                    return Some(self.assets.len() - 1);
                }
                Ok(target_meta) => {
                    if !target_meta.is_file() {
                        return None;
                    }
                    let resolved = fs::canonicalize(path).ok();
                    if security::is_credential_link(path, resolved.as_deref()) {
                        self.skip_credential();
                        return None;
                    }
                    (SourceKind::Symlink, fs::read(path))
                }
            }
        } else if file_type.is_file() {
            if security::is_credential_path(path) {
                self.skip_credential();
                return None;
            }
            (SourceKind::Regular, fs::read(path))
        } else {
            return None;
        };

        let bytes = match data_result {
            Ok(bytes) => bytes,
            Err(err) => {
                self.warn(
                    "read_error",
                    Some(path),
                    format!("cannot read {}: {err}", path.display()),
                );
                return None;
            }
        };

        let size_bytes = bytes.len() as u64;
        let sha256 = Some(sha256_hex(&bytes));
        let content = match String::from_utf8(bytes) {
            Ok(text) => Some(text),
            Err(_) => {
                self.warn(
                    "invalid_utf8",
                    Some(path),
                    format!(
                        "{} is not valid UTF-8; recorded metadata without content",
                        path.display()
                    ),
                );
                None
            }
        };

        let asset = Asset {
            id: Asset::make_id(self.agent, asset_type, path, name),
            agent: self.agent.to_string(),
            asset_type,
            name: name.to_string(),
            path: path.to_path_buf(),
            load_mode,
            enabled: true,
            source,
            size_bytes,
            sha256,
            mtime,
            est_tokens: 0,
            token_source: TokenSource::None,
            tokenizer_name: "none".to_string(),
            estimated: false,
            duplicate: false,
            content,
            mcp: None,
        };
        self.assets.push(asset);
        Some(self.assets.len() - 1)
    }

    /// Add an asset derived from configuration content (e.g. an inline hook
    /// command). It has no backing file of its own, so `sha256` stays `None`.
    pub fn add_derived(
        &mut self,
        path: &Path,
        asset_type: AssetType,
        name: &str,
        content: String,
        load_mode: LoadMode,
    ) -> usize {
        let mtime = fs::metadata(path)
            .ok()
            .and_then(|m| m.modified().ok())
            .map(format_time);
        let asset = Asset {
            id: Asset::make_id(self.agent, asset_type, path, name),
            agent: self.agent.to_string(),
            asset_type,
            name: name.to_string(),
            path: path.to_path_buf(),
            load_mode,
            enabled: true,
            source: SourceKind::Regular,
            size_bytes: content.len() as u64,
            sha256: None,
            mtime,
            est_tokens: 0,
            token_source: TokenSource::None,
            tokenizer_name: "none".to_string(),
            estimated: false,
            duplicate: false,
            content: Some(content),
            mcp: None,
        };
        self.assets.push(asset);
        self.assets.len() - 1
    }

    /// Record a broken symlink asset.
    pub fn add_broken_symlink(
        &mut self,
        path: &Path,
        asset_type: AssetType,
        name: &str,
        load_mode: LoadMode,
    ) {
        if security::is_credential_path(path) {
            self.skip_credential();
            return;
        }
        let mtime = fs::symlink_metadata(path)
            .ok()
            .and_then(|m| m.modified().ok())
            .map(format_time);
        let asset = self.broken_asset(path, asset_type, name, load_mode, mtime);
        self.assets.push(asset);
    }

    fn broken_asset(
        &self,
        path: &Path,
        asset_type: AssetType,
        name: &str,
        load_mode: LoadMode,
        mtime: Option<String>,
    ) -> Asset {
        Asset {
            id: Asset::make_id(self.agent, asset_type, path, name),
            agent: self.agent.to_string(),
            asset_type,
            name: name.to_string(),
            path: path.to_path_buf(),
            load_mode,
            enabled: true,
            source: SourceKind::BrokenSymlink,
            size_bytes: 0,
            sha256: None,
            mtime,
            est_tokens: 0,
            token_source: TokenSource::None,
            tokenizer_name: "none".to_string(),
            estimated: false,
            duplicate: false,
            content: None,
            mcp: None,
        }
    }

    /// Add one asset per configured MCP server.
    pub fn add_mcp_servers(
        &mut self,
        config_path: &Path,
        servers: Vec<McpServerConfig>,
        disabled: &[String],
    ) {
        let mtime = fs::metadata(config_path)
            .ok()
            .and_then(|m| m.modified().ok())
            .map(format_time);
        for server in servers {
            let enabled = !disabled.iter().any(|name| name == &server.name);
            let name = server.name.clone();
            self.assets.push(Asset {
                id: Asset::make_id(self.agent, AssetType::McpServer, config_path, &name),
                agent: self.agent.to_string(),
                asset_type: AssetType::McpServer,
                name,
                path: config_path.to_path_buf(),
                load_mode: LoadMode::AlwaysOn,
                enabled,
                source: SourceKind::Regular,
                size_bytes: 0,
                sha256: None,
                mtime: mtime.clone(),
                est_tokens: 0,
                token_source: TokenSource::None,
                tokenizer_name: "none".to_string(),
                estimated: false,
                duplicate: false,
                content: None,
                mcp: Some(server),
            });
        }
    }

    /// Read and parse a JSON config file that is also recorded as a `Config`
    /// asset. Returns `None` when missing, credential-like, non-UTF-8 or
    /// malformed (malformed inputs add a partial-scan warning).
    pub fn read_json_config(
        &mut self,
        path: &Path,
        asset_type: AssetType,
        name: &str,
        kind: &str,
    ) -> Option<serde_json::Value> {
        let index = self.add_file(path, asset_type, name, LoadMode::ConfigOnly)?;
        let text = self.assets[index].content.clone()?;
        match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(value) => Some(value),
            Err(err) => {
                self.warn(
                    kind,
                    Some(path),
                    format!("malformed JSON in {}: {err}", path.display()),
                );
                None
            }
        }
    }

    /// Read and parse a TOML config file that is also recorded as a `Config`
    /// asset.
    pub fn read_toml_config(&mut self, path: &Path, name: &str, kind: &str) -> Option<toml::Value> {
        let index = self.add_file(path, AssetType::Config, name, LoadMode::ConfigOnly)?;
        let text = self.assets[index].content.clone()?;
        match toml::from_str::<toml::Value>(&text) {
            Ok(value) => Some(value),
            Err(err) => {
                self.warn(
                    kind,
                    Some(path),
                    format!("malformed TOML in {}: {err}", path.display()),
                );
                None
            }
        }
    }
}

/// Format a system time as RFC 3339 UTC with second precision.
pub fn format_time(time: SystemTime) -> String {
    let datetime: DateTime<Utc> = time.into();
    datetime.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Lowercase hex SHA-256 digest of bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Extract the optional YAML frontmatter block (between leading `---` lines).
pub fn frontmatter_block(content: &str) -> Option<&str> {
    let normalized = content.strip_prefix('\u{feff}').unwrap_or(content);
    let after_open = normalized
        .strip_prefix("---\n")
        .or_else(|| normalized.strip_prefix("---\r\n"))?;
    let mut offset = 0usize;
    for line in after_open.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed == "---" {
            return Some(&after_open[..offset]);
        }
        offset += line.len();
    }
    None
}

/// Whether content has frontmatter with a `paths:` or `globs:` key.
pub fn has_path_scoping(content: &str) -> bool {
    frontmatter_block(content).is_some_and(|block| {
        block.lines().any(|line| {
            let trimmed = line.trim_start();
            trimmed.starts_with("paths:") || trimmed.starts_with("globs:")
        })
    })
}

/// Return sorted directory entries, or `Err` when the directory cannot be read.
pub fn sorted_entries(dir: &Path) -> std::io::Result<Vec<fs::DirEntry>> {
    let mut entries: Vec<fs::DirEntry> = Vec::new();
    for entry in fs::read_dir(dir)? {
        match entry {
            Ok(entry) => entries.push(entry),
            Err(_) => continue,
        }
    }
    entries.sort_by_key(|entry| entry.file_name());
    Ok(entries)
}

/// Handle a directory read failure: missing directories are ignored, other
/// errors produce a partial-scan warning.
pub fn handle_dir_error(collector: &mut ScanCollector, dir: &Path, err: &std::io::Error) {
    if err.kind() != std::io::ErrorKind::NotFound {
        collector.warn(
            "read_dir_error",
            Some(dir),
            format!("cannot read directory {}: {err}", dir.display()),
        );
    }
}

/// Scan a flat directory of Markdown files (agents, commands, output styles).
pub fn scan_md_dir(dir: &Path, asset_type: AssetType, collector: &mut ScanCollector) {
    let entries = match sorted_entries(dir) {
        Ok(entries) => entries,
        Err(err) => {
            handle_dir_error(collector, dir, &err);
            return;
        }
    };
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.ends_with(".md") {
            continue;
        }
        collector.add_file(&path, asset_type, &name, LoadMode::OnDemand);
    }
}

/// Scan a rules directory (`*.md`). Rules carrying `paths:`/`globs:`
/// frontmatter are on-demand; all others are always-on.
pub fn scan_rules_dir(dir: &Path, collector: &mut ScanCollector) {
    let entries = match sorted_entries(dir) {
        Ok(entries) => entries,
        Err(err) => {
            handle_dir_error(collector, dir, &err);
            return;
        }
    };
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.ends_with(".md") {
            continue;
        }
        if let Some(index) = collector.add_file(&path, AssetType::Rule, &name, LoadMode::AlwaysOn) {
            let scoped = collector.assets[index]
                .content
                .as_deref()
                .is_some_and(has_path_scoping);
            if scoped {
                collector.assets[index].load_mode = LoadMode::OnDemand;
            }
        }
    }
}

/// Scan cursor rules (`*.mdc` / `*.md`) with the same frontmatter convention.
pub fn scan_cursor_rules_dir(dir: &Path, collector: &mut ScanCollector) {
    let entries = match sorted_entries(dir) {
        Ok(entries) => entries,
        Err(err) => {
            handle_dir_error(collector, dir, &err);
            return;
        }
    };
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if !(name.ends_with(".mdc") || name.ends_with(".md")) {
            continue;
        }
        if let Some(index) = collector.add_file(&path, AssetType::Rule, &name, LoadMode::AlwaysOn) {
            let scoped = collector.assets[index]
                .content
                .as_deref()
                .is_some_and(has_path_scoping);
            if scoped {
                collector.assets[index].load_mode = LoadMode::OnDemand;
            }
        }
    }
}

/// Scan `skills/<skill>/SKILL.md` entries, including broken symlinks.
pub fn scan_skills_dir(dir: &Path, collector: &mut ScanCollector) {
    let entries = match sorted_entries(dir) {
        Ok(entries) => entries,
        Err(err) => {
            handle_dir_error(collector, dir, &err);
            return;
        }
    };
    for entry in entries {
        let path = entry.path();
        let entry_name = entry.file_name().to_string_lossy().to_string();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) => {
                collector.warn(
                    "metadata_error",
                    Some(&path),
                    format!("cannot stat {}: {err}", path.display()),
                );
                continue;
            }
        };
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            match fs::metadata(&path) {
                Err(_) => {
                    collector.add_broken_symlink(
                        &path,
                        AssetType::Skill,
                        &entry_name,
                        LoadMode::OnDemand,
                    );
                }
                Ok(target) if target.is_dir() => {
                    collector.add_file(
                        &path.join("SKILL.md"),
                        AssetType::Skill,
                        &entry_name,
                        LoadMode::OnDemand,
                    );
                }
                Ok(target) if target.is_file() && entry_name == "SKILL.md" => {
                    let skill_name = path
                        .parent()
                        .and_then(Path::file_name)
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "SKILL.md".to_string());
                    collector.add_file(&path, AssetType::Skill, &skill_name, LoadMode::OnDemand);
                }
                Ok(_) => {}
            }
        } else if file_type.is_dir() {
            collector.add_file(
                &path.join("SKILL.md"),
                AssetType::Skill,
                &entry_name,
                LoadMode::OnDemand,
            );
        } else if file_type.is_file() && entry_name == "SKILL.md" {
            let skill_name = path
                .parent()
                .and_then(Path::file_name)
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "SKILL.md".to_string());
            collector.add_file(&path, AssetType::Skill, &skill_name, LoadMode::OnDemand);
        }
    }
}

/// Recursively visit files under `dir` without following directory symlinks.
/// Broken symlinks encountered at any depth are passed to `visit`.
pub fn walk_files(
    dir: &Path,
    collector: &mut ScanCollector,
    visit: &mut dyn FnMut(&mut ScanCollector, &Path),
) {
    let mut stack: Vec<PathBuf> = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries = match sorted_entries(&current) {
            Ok(entries) => entries,
            Err(err) => {
                handle_dir_error(collector, &current, &err);
                continue;
            }
        };
        let mut subdirs: Vec<PathBuf> = Vec::new();
        for entry in entries {
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(err) => {
                    collector.warn(
                        "metadata_error",
                        Some(&path),
                        format!("cannot stat {}: {err}", path.display()),
                    );
                    continue;
                }
            };
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                match fs::metadata(&path) {
                    Err(_) => visit(collector, &path),
                    Ok(target) if target.is_file() => visit(collector, &path),
                    Ok(_) => {}
                }
            } else if file_type.is_dir() {
                subdirs.push(path);
            } else if file_type.is_file() {
                visit(collector, &path);
            }
        }
        // Push in reverse so traversal stays sorted lexicographically.
        for subdir in subdirs.into_iter().rev() {
            stack.push(subdir);
        }
    }
}

/// Scan a hooks directory: every file becomes an `EventDriven` hook asset.
pub fn scan_hooks_dir(dir: &Path, collector: &mut ScanCollector) {
    walk_files(dir, collector, &mut |collector, path| {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "hook".to_string());
        collector.add_file(path, AssetType::Hook, &name, LoadMode::EventDriven);
    });
}

/// Scan Claude Code memory files under `~/.claude/projects/*/memory/*.md`.
/// `MEMORY.md` is always-on; other memory notes are on-demand.
pub fn scan_project_memory(projects_dir: &Path, collector: &mut ScanCollector) {
    let projects = match sorted_entries(projects_dir) {
        Ok(entries) => entries,
        Err(err) => {
            handle_dir_error(collector, projects_dir, &err);
            return;
        }
    };
    for project in projects {
        let memory_dir = project.path().join("memory");
        let entries = match sorted_entries(&memory_dir) {
            Ok(entries) => entries,
            Err(err) => {
                handle_dir_error(collector, &memory_dir, &err);
                continue;
            }
        };
        for entry in entries {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.ends_with(".md") {
                continue;
            }
            let load_mode = if name == "MEMORY.md" {
                LoadMode::AlwaysOn
            } else {
                LoadMode::OnDemand
            };
            collector.add_file(&path, AssetType::Memory, &name, load_mode);
        }
    }
}

/// Scan a flat memory directory (`~/.claude/memory`).
pub fn scan_memory_dir(dir: &Path, collector: &mut ScanCollector) {
    let entries = match sorted_entries(dir) {
        Ok(entries) => entries,
        Err(err) => {
            handle_dir_error(collector, dir, &err);
            return;
        }
    };
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.ends_with(".md") {
            continue;
        }
        let load_mode = if name == "MEMORY.md" {
            LoadMode::AlwaysOn
        } else {
            LoadMode::OnDemand
        };
        collector.add_file(&path, AssetType::Memory, &name, load_mode);
    }
}

/// Parse Claude-style `mcpServers` JSON and add MCP assets.
pub fn scan_claude_mcp_json(path: &Path, name: &str, collector: &mut ScanCollector) {
    let Some(value) = collector.read_json_config(path, AssetType::Config, name, "malformed_json")
    else {
        return;
    };
    let mut structure_ok = true;
    let mut servers: Vec<McpServerConfig> = Vec::new();
    if let Some(servers_value) = value.get("mcpServers") {
        match servers_value.as_object() {
            Some(map) => {
                for (server_name, entry) in map {
                    let Some(obj) = entry.as_object() else {
                        structure_ok = false;
                        continue;
                    };
                    let command = obj
                        .get("command")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string);
                    let url = obj
                        .get("url")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string);
                    if command.is_none() && url.is_none() {
                        structure_ok = false;
                        continue;
                    }
                    let args = obj
                        .get("args")
                        .and_then(serde_json::Value::as_array)
                        .map(|items| {
                            items
                                .iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let env = obj
                        .get("env")
                        .and_then(serde_json::Value::as_object)
                        .map(|env_map| {
                            env_map
                                .iter()
                                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                                .collect()
                        })
                        .unwrap_or_default();
                    servers.push(McpServerConfig {
                        name: server_name.clone(),
                        command,
                        args,
                        url,
                        env,
                        config_path: path.to_path_buf(),
                    });
                }
            }
            None => structure_ok = false,
        }
    }
    if !structure_ok {
        collector.warn(
            "malformed_mcp_config",
            Some(path),
            format!(
                "some MCP server entries in {} are malformed and were skipped",
                path.display()
            ),
        );
    }
    let disabled: Vec<String> = value
        .get("disabledMcpServers")
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    servers.sort_by(|a, b| a.name.cmp(&b.name));
    collector.add_mcp_servers(path, servers, &disabled);
}

/// Parse Codex `config.toml` and add its `mcp_servers` entries as MCP assets.
pub fn scan_codex_config(path: &Path, collector: &mut ScanCollector) {
    let Some(value) = collector.read_toml_config(path, "config.toml", "malformed_toml") else {
        return;
    };
    let mut structure_ok = true;
    let mut servers: Vec<McpServerConfig> = Vec::new();
    if let Some(mcp_value) = value.get("mcp_servers") {
        match mcp_value.as_table() {
            Some(table) => {
                for (server_name, entry) in table {
                    let Some(obj) = entry.as_table() else {
                        structure_ok = false;
                        continue;
                    };
                    let command = obj
                        .get("command")
                        .and_then(toml::Value::as_str)
                        .map(str::to_string);
                    let url = obj
                        .get("url")
                        .and_then(toml::Value::as_str)
                        .map(str::to_string);
                    if command.is_none() && url.is_none() {
                        structure_ok = false;
                        continue;
                    }
                    let args = obj
                        .get("args")
                        .and_then(toml::Value::as_array)
                        .map(|items| {
                            items
                                .iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let env = obj
                        .get("env")
                        .and_then(toml::Value::as_table)
                        .map(|env_table| {
                            env_table
                                .iter()
                                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                                .collect()
                        })
                        .unwrap_or_default();
                    servers.push(McpServerConfig {
                        name: server_name.clone(),
                        command,
                        args,
                        url,
                        env,
                        config_path: path.to_path_buf(),
                    });
                }
            }
            None => structure_ok = false,
        }
    }
    if !structure_ok {
        collector.warn(
            "malformed_mcp_config",
            Some(path),
            format!(
                "some MCP server entries in {} are malformed and were skipped",
                path.display()
            ),
        );
    }
    servers.sort_by(|a, b| a.name.cmp(&b.name));
    collector.add_mcp_servers(path, servers, &[]);
}

/// Extract inline hook commands from a Claude `settings.json` file and add one
/// `EventDriven` hook asset per command.
pub fn scan_settings_hooks(path: &Path, collector: &mut ScanCollector) {
    let Some(value) =
        collector.read_json_config(path, AssetType::Config, "settings.json", "malformed_json")
    else {
        return;
    };
    let Some(hooks) = value.get("hooks").and_then(serde_json::Value::as_object) else {
        return;
    };
    let mut events: Vec<(&String, &serde_json::Value)> = hooks.iter().collect();
    events.sort_by(|a, b| a.0.cmp(b.0));
    let mut derived: Vec<(String, String)> = Vec::new();
    for (event, value) in events {
        let Some(entries) = value.as_array() else {
            continue;
        };
        for (i, entry) in entries.iter().enumerate() {
            if let Some(command) = entry.get("command").and_then(serde_json::Value::as_str) {
                derived.push((format!("hook:{event}#{i}"), command.to_string()));
            }
            if let Some(sub) = entry.get("hooks").and_then(serde_json::Value::as_array) {
                for (j, hook) in sub.iter().enumerate() {
                    if let Some(command) = hook.get("command").and_then(serde_json::Value::as_str) {
                        let name = if sub.len() > 1 {
                            format!("hook:{event}#{i}.{j}")
                        } else {
                            format!("hook:{event}#{i}")
                        };
                        derived.push((name, command.to_string()));
                    }
                }
            }
        }
    }
    derived.sort();
    for (name, command) in derived {
        collector.add_derived(path, AssetType::Hook, &name, command, LoadMode::EventDriven);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frontmatter_scoping_detection() {
        assert!(has_path_scoping(
            "---\npaths:\n  - \"src/**/*.rs\"\n---\nbody"
        ));
        assert!(has_path_scoping("---\r\nglobs: [\"*.ts\"]\r\n---\r\nbody"));
        assert!(!has_path_scoping("---\nname: demo\n---\nbody"));
        assert!(!has_path_scoping("# no frontmatter\npaths: nope"));
    }

    #[test]
    fn agent_name_normalization() {
        assert_eq!(normalize_agent_name("Claude-Code"), Some(AGENT_CLAUDE_CODE));
        assert_eq!(normalize_agent_name("codex"), Some(AGENT_CODEX));
        assert_eq!(normalize_agent_name("cursor"), Some(AGENT_CURSOR));
        assert_eq!(normalize_agent_name("antigravity"), Some(AGENT_ANTIGRAVITY));
        assert_eq!(normalize_agent_name("unknown"), None);
    }
}
