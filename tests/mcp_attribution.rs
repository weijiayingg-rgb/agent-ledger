//! Integration tests for three-tier MCP cost attribution (milestone M2).

use agent_ledger::mcp::attribute_mcp;
use agent_ledger::model::{Asset, AssetType, TokenSource};
use agent_ledger::scan::{scan_all, ScanContext};
use agent_ledger::tokenizer::CharApprox;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn ledger_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ledger"))
}

fn scan_mcp_assets(home: &Path) -> Vec<Asset> {
    let ctx = ScanContext::new(
        home.to_path_buf(),
        home.join("cwd"),
        false,
        Some(vec!["claude_code".to_string()]),
    );
    let out = scan_all(&ctx).expect("scan should succeed");
    out.assets
        .into_iter()
        .filter(|a| a.asset_type == AssetType::McpServer)
        .collect()
}

fn write_mcp_json(home: &Path, servers_json: &str) {
    let cwd = home.join("cwd");
    std::fs::create_dir_all(&cwd).expect("create cwd");
    std::fs::write(cwd.join(".mcp.json"), servers_json).expect("write .mcp.json");
}

/// Build `.mcp.json` via serde_json so platform path separators (e.g.
/// Windows backslashes in the binary path) are escaped correctly.
fn write_mcp_server(home: &Path, name: &str, server: serde_json::Value) {
    let cwd = home.join("cwd");
    std::fs::create_dir_all(&cwd).expect("create cwd");
    let mut servers = serde_json::Map::new();
    servers.insert(name.to_string(), server);
    let config = serde_json::json!({ "mcpServers": servers });
    std::fs::write(cwd.join(".mcp.json"), config.to_string()).expect("write .mcp.json");
}

fn mock_server_config(mock_mode: &str) -> serde_json::Value {
    serde_json::json!({
        "command": ledger_bin().to_string_lossy(),
        "args": [],
        "env": { "AGENT_LEDGER_INTERNAL_MOCK_MCP": mock_mode }
    })
}

#[test]
fn default_attribution_uses_static_est_and_never_connects_to_network() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind localhost");
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();

    write_mcp_json(
        tmp.path(),
        &format!(r#"{{"mcpServers":{{"remote-tools":{{"url":"http://127.0.0.1:{port}/mcp"}}}}}}"#),
    );
    let mut assets = scan_mcp_assets(tmp.path());
    assert_eq!(assets.len(), 1);
    let warnings = attribute_mcp(&mut assets, tmp.path(), false, 1_000, &CharApprox);
    assert!(warnings.is_empty());
    let asset = &assets[0];
    assert_eq!(asset.token_source, TokenSource::StaticEst);
    assert_eq!(asset.tokenizer_name, "static_est_heuristic");
    assert!(asset.estimated);
    assert!(asset.est_tokens > 0);
    // No connection was attempted.
    assert!(listener.accept().is_err());
}

#[cfg(unix)]
#[test]
fn default_attribution_spawns_zero_child_processes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let marker = tmp.path().join("marker-spawned");
    write_mcp_json(
        tmp.path(),
        &format!(
            r#"{{"mcpServers":{{"spawner":{{"command":"sh","args":["-c","touch {}"]}}}}}}"#,
            marker.display()
        ),
    );
    let mut assets = scan_mcp_assets(tmp.path());
    assert_eq!(assets.len(), 1);
    let warnings = attribute_mcp(&mut assets, tmp.path(), false, 1_000, &CharApprox);
    assert!(warnings.is_empty());
    assert_eq!(assets[0].token_source, TokenSource::StaticEst);
    assert!(
        !marker.exists(),
        "default run must not spawn configured MCP servers"
    );
}

#[test]
fn session_log_backfill_overrides_static_estimate() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_mcp_json(
        tmp.path(),
        r#"{"mcpServers":{"docs-search":{"command":"node","args":["search.js"]}}}"#,
    );
    let log_dir = tmp.path().join(".claude/projects/-demo");
    std::fs::create_dir_all(&log_dir).unwrap();
    std::fs::write(
        log_dir.join("session.jsonl"),
        r#"{"type":"system","subtype":"init","tools":["mcp__docs-search__search","mcp__docs-search__fetch","mcp__docs-search__open","Bash"]}"#,
    )
    .unwrap();

    let mut assets = scan_mcp_assets(tmp.path());
    let warnings = attribute_mcp(&mut assets, tmp.path(), false, 1_000, &CharApprox);
    assert!(warnings.is_empty());
    let asset = &assets[0];
    assert_eq!(asset.token_source, TokenSource::SessionLog);
    assert_eq!(asset.tokenizer_name, "session_log_heuristic");
    assert_eq!(asset.est_tokens, 1_200 + 3 * 350);
    assert!(asset.estimated);
}

#[test]
fn probe_mock_stdio_responder_reports_tools() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_mcp_server(tmp.path(), "mock", mock_server_config("ok"));
    let mut assets = scan_mcp_assets(tmp.path());
    let warnings = attribute_mcp(&mut assets, tmp.path(), true, 5_000, &CharApprox);
    assert!(warnings.is_empty(), "warnings: {warnings:?}");
    let asset = &assets[0];
    assert_eq!(asset.token_source, TokenSource::McpProbe);
    assert_eq!(asset.tokenizer_name, "char_approx");
    assert!(!asset.estimated);
    assert!(asset.est_tokens > 10, "tokens: {}", asset.est_tokens);
}

#[test]
fn probe_failure_falls_back_to_static_est_with_warning() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_mcp_server(tmp.path(), "mock-fail", mock_server_config("fail"));
    let mut assets = scan_mcp_assets(tmp.path());
    let warnings = attribute_mcp(&mut assets, tmp.path(), true, 5_000, &CharApprox);
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].kind, "mcp_probe_failed");
    assert!(warnings[0].message.contains("mock-fail"));
    let asset = &assets[0];
    assert_eq!(asset.token_source, TokenSource::StaticEst);
    assert!(asset.estimated);
}

#[test]
fn probe_timeout_falls_back_quickly() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_mcp_server(tmp.path(), "mock-hang", mock_server_config("hang"));
    let mut assets = scan_mcp_assets(tmp.path());
    let started = Instant::now();
    let warnings = attribute_mcp(&mut assets, tmp.path(), true, 300, &CharApprox);
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].kind, "mcp_probe_failed");
    assert!(warnings[0].message.contains("timed out"));
    assert_eq!(assets[0].token_source, TokenSource::StaticEst);
}

#[test]
fn probe_big_mock_server_exceeds_single_server_threshold() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_mcp_server(tmp.path(), "mock-big", mock_server_config("big"));
    let mut assets = scan_mcp_assets(tmp.path());
    let warnings = attribute_mcp(&mut assets, tmp.path(), true, 5_000, &CharApprox);
    assert!(warnings.is_empty(), "warnings: {warnings:?}");
    let asset = &assets[0];
    assert_eq!(asset.token_source, TokenSource::McpProbe);
    assert!(
        asset.est_tokens > 10_000,
        "expected >10000 tokens, got {}",
        asset.est_tokens
    );
}

#[test]
fn probe_localhost_http_server() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind localhost");
    let port = listener.local_addr().unwrap().port();

    let server = std::thread::spawn(move || {
        for _ in 0..3 {
            let (stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                let trimmed = line.trim_end();
                if trimmed.is_empty() {
                    break;
                }
                if let Some((name, value)) = trimmed.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        content_length = value.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_length];
            reader.read_exact(&mut body).expect("read body");
            let request: serde_json::Value =
                serde_json::from_slice(&body).expect("request must be JSON");
            let method = request.get("method").and_then(|v| v.as_str()).unwrap_or("");
            let id = request.get("id").cloned();
            let (status, payload) = match (method, id) {
                ("initialize", Some(id)) => (
                    "200 OK",
                    Some(format!(
                        r#"{{"jsonrpc":"2.0","id":{id},"result":{{"protocolVersion":"2024-11-05","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"http-mock","version":"0.1.0"}}}}}}"#
                    )),
                ),
                ("tools/list", Some(id)) => (
                    "200 OK",
                    Some(format!(
                        r#"{{"jsonrpc":"2.0","id":{id},"result":{{"tools":[{{"name":"http_tool","description":"An HTTP mock tool","inputSchema":{{"type":"object"}}}}]}}}}"#
                    )),
                ),
                _ => ("202 Accepted", None),
            };
            let mut out = stream;
            let payload = payload.unwrap_or_default();
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            out.write_all(response.as_bytes()).unwrap();
            out.flush().unwrap();
        }
    });

    let tmp = tempfile::tempdir().expect("tempdir");
    write_mcp_json(
        tmp.path(),
        &format!(r#"{{"mcpServers":{{"http-mock":{{"url":"http://127.0.0.1:{port}/mcp"}}}}}}"#),
    );
    let mut assets = scan_mcp_assets(tmp.path());
    let warnings = attribute_mcp(&mut assets, tmp.path(), true, 5_000, &CharApprox);
    server.join().expect("http mock server thread");
    assert!(warnings.is_empty(), "warnings: {warnings:?}");
    assert_eq!(assets[0].token_source, TokenSource::McpProbe);
    assert!(assets[0].est_tokens > 0);
}
