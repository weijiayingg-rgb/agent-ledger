//! Best-effort, read-only backfill from local Claude Code / Codex session
//! logs.
//!
//! Session logs occasionally record the tool names exposed by MCP servers
//! (e.g. `mcp__server__tool`). The index counts unique tool names observed per
//! server so the estimator can use a narrower per-tool heuristic than
//! `static_est`. Logs are only ever opened for reading.

use crate::config::{
    SESSION_LOG_MAX_FILES, SESSION_LOG_MAX_FILE_BYTES, SESSION_LOG_MAX_TOTAL_BYTES,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Number of distinct MCP tools observed per server across capped logs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionLogIndex {
    tools_by_server: BTreeMap<String, BTreeSet<String>>,
}

impl SessionLogIndex {
    /// Load the index from `~/.claude/projects/**/*.jsonl` and
    /// `~/.codex/sessions/**/*.jsonl`, capped by file count and bytes read.
    /// Missing or unreadable logs are silently ignored.
    pub fn load(home: &Path) -> Self {
        let mut files: Vec<LogFile> = Vec::new();
        collect_logs(&home.join(".claude").join("projects"), 0, &mut files);
        collect_logs(&home.join(".codex").join("sessions"), 0, &mut files);
        // Newest first, deterministic tie-break by path.
        files.sort_by(|a, b| b.mtime.cmp(&a.mtime).then_with(|| a.path.cmp(&b.path)));
        files.truncate(SESSION_LOG_MAX_FILES);

        let mut index = Self::default();
        let mut total_bytes = 0u64;
        for file in files {
            if total_bytes >= SESSION_LOG_MAX_TOTAL_BYTES {
                break;
            }
            let remaining = SESSION_LOG_MAX_TOTAL_BYTES - total_bytes;
            let cap = SESSION_LOG_MAX_FILE_BYTES.min(remaining);
            let Some(bytes) = read_capped(&file.path, cap) else {
                continue;
            };
            total_bytes += bytes.len() as u64;
            let text = String::from_utf8_lossy(&bytes);
            for line in text.lines() {
                let Ok(value) = serde_json::from_str::<Value>(line) else {
                    continue;
                };
                collect_tool_refs(&value, &mut index.tools_by_server);
            }
        }
        index
    }

    /// Number of distinct tools observed for `server`, or `None` when the logs
    /// contain no evidence for that server.
    pub fn tool_count(&self, server: &str) -> Option<usize> {
        let tools = self.tools_by_server.get(server)?;
        if tools.is_empty() {
            None
        } else {
            Some(tools.len())
        }
    }

    /// Server names observed in session logs.
    pub fn server_names(&self) -> Vec<&str> {
        self.tools_by_server.keys().map(String::as_str).collect()
    }
}

struct LogFile {
    path: PathBuf,
    mtime: Option<SystemTime>,
}

fn collect_logs(dir: &Path, depth: usize, out: &mut Vec<LogFile>) {
    if depth > 8 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_logs(&path, depth + 1, out);
        } else if meta.is_file() && path.extension().is_some_and(|ext| ext == "jsonl") {
            out.push(LogFile {
                mtime: meta.modified().ok(),
                path,
            });
        }
    }
}

fn read_capped(path: &Path, cap: u64) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    let mut buffer = Vec::new();
    file.take(cap).read_to_end(&mut buffer).ok()?;
    Some(buffer)
}

fn collect_tool_refs(value: &Value, out: &mut BTreeMap<String, BTreeSet<String>>) {
    match value {
        Value::Object(map) => {
            if let Some(Value::Array(items)) = map.get("tools") {
                for item in items {
                    if let Value::String(name) = item {
                        record_tool_ref(name, out);
                    } else if let Some(obj) = item.as_object() {
                        if let Some(name) = obj.get("name").and_then(Value::as_str) {
                            record_tool_ref(name, out);
                        }
                    }
                }
            }
            for key in ["name", "tool_name", "tool"] {
                if let Some(Value::String(name)) = map.get(key) {
                    record_tool_ref(name, out);
                }
            }
            for child in map.values() {
                collect_tool_refs(child, out);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_tool_refs(child, out);
            }
        }
        _ => {}
    }
}

fn record_tool_ref(raw: &str, out: &mut BTreeMap<String, BTreeSet<String>>) {
    let Some(rest) = raw.strip_prefix("mcp__") else {
        return;
    };
    let mut parts = rest.splitn(2, "__");
    let (Some(server), Some(tool)) = (parts.next(), parts.next()) else {
        return;
    };
    if server.is_empty() || tool.is_empty() {
        return;
    }
    out.entry(server.to_string())
        .or_default()
        .insert(tool.to_string());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tool_names_from_claude_init_and_tool_use_events() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join(".claude/projects/-demo");
        std::fs::create_dir_all(&dir).unwrap();
        let log = [
            r#"{"type":"system","subtype":"init","tools":["mcp__docs-search__search","mcp__docs-search__fetch","Bash","Read"]}"#,
            r#"{"type":"assistant","message":{"content":[{"type":"tool_use","name":"mcp__docs-search__search","id":"1"}]}}"#,
            "not json at all",
        ]
        .join("\n");
        std::fs::write(dir.join("session.jsonl"), log).unwrap();

        let index = SessionLogIndex::load(tmp.path());
        assert_eq!(index.tool_count("docs-search"), Some(2));
        assert_eq!(index.tool_count("unknown"), None);
        assert_eq!(index.server_names(), vec!["docs-search"]);
    }

    #[test]
    fn parses_codex_session_logs() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join(".codex/sessions/2026/01/01");
        std::fs::create_dir_all(&dir).unwrap();
        let log = r#"{"name":"mcp__codex-tools__run","type":"function_call"}"#;
        std::fs::write(dir.join("rollout.jsonl"), log).unwrap();

        let index = SessionLogIndex::load(tmp.path());
        assert_eq!(index.tool_count("codex-tools"), Some(1));
    }

    #[test]
    fn missing_log_directories_yield_empty_index() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let index = SessionLogIndex::load(tmp.path());
        assert!(index.server_names().is_empty());
    }
}
