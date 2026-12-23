//! Opt-in live MCP probing (`--probe-mcp`).
//!
//! Only runs when explicitly requested. Supports:
//! * stdio JSON-RPC servers (`initialize` -> `notifications/initialized` ->
//!   `tools/list`) with an overall per-server timeout, and
//! * plain `http://` URLs whose host is `localhost`, `127.0.0.1` or `::1`.
//!
//! Anything else fails fast with an error so the caller can fall back to
//! `static_est`.

use crate::model::McpServerConfig;
use crate::tokenizer::Tokenizer;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Successful probe result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    /// Tokens of the serialized `result.tools` array from `tools/list`.
    pub tokens: usize,
    /// Name of the tokenizer used.
    pub tokenizer_name: String,
}

/// Probe one configured MCP server and return the token cost of its tool
/// definitions. Never called unless `--probe-mcp` is passed.
pub fn probe_server(
    config: &McpServerConfig,
    timeout_ms: u64,
    tokenizer: &dyn Tokenizer,
) -> Result<ProbeResult, String> {
    let tool_defs_json = if config.is_stdio() {
        probe_stdio(config, timeout_ms)?
    } else if let Some(url) = &config.url {
        probe_http(url, timeout_ms)?
    } else {
        return Err("server has neither a command nor a url".to_string());
    };
    Ok(ProbeResult {
        tokens: tokenizer.count(&tool_defs_json),
        tokenizer_name: tokenizer.name().to_string(),
    })
}

fn initialize_request() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "agent-ledger", "version": env!("CARGO_PKG_VERSION") }
        }
    })
}

fn initialized_notification() -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {}
    })
}

fn tools_list_request() -> Value {
    json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} })
}

// ---------------------------------------------------------------------------
// stdio transport
// ---------------------------------------------------------------------------

fn probe_stdio(config: &McpServerConfig, timeout_ms: u64) -> Result<String, String> {
    let command = config
        .command
        .as_deref()
        .ok_or_else(|| "missing stdio command".to_string())?;
    let mut cmd = Command::new(command);
    cmd.args(&config.args);
    for (key, value) in &config.env {
        cmd.env(key, value);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|err| format!("failed to spawn '{command}': {err}"))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| "failed to capture child stdin".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "failed to capture child stdout".to_string())?;

    let (tx, rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let result = stdio_exchange(stdin, stdout);
        let _ = tx.send(result);
    });

    let outcome = rx.recv_timeout(Duration::from_millis(timeout_ms.max(1)));
    // Terminate the server regardless of outcome; this also unblocks the worker.
    let _ = child.kill();
    let _ = child.wait();
    let _ = worker.join();

    let inner = match outcome {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            return Err(format!("timed out after {timeout_ms}ms"));
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            return Err("probe worker terminated unexpectedly".to_string());
        }
    };
    inner
}

fn stdio_exchange(stdin: ChildStdin, stdout: ChildStdout) -> Result<String, String> {
    let mut writer = BufWriter::new(stdin);
    let mut reader = BufReader::new(stdout);

    send_line(&mut writer, &initialize_request())?;
    let init_response = read_response(&mut reader, 1)?;
    if let Some(error) = init_response.get("error") {
        return Err(format!("initialize error: {error}"));
    }

    send_line(&mut writer, &initialized_notification())?;
    send_line(&mut writer, &tools_list_request())?;
    let list_response = read_response(&mut reader, 2)?;
    if let Some(error) = list_response.get("error") {
        return Err(format!("tools/list error: {error}"));
    }
    extract_tools_json(&list_response)
}

fn send_line<W: Write>(writer: &mut W, value: &Value) -> Result<(), String> {
    let text = serde_json::to_string(value).map_err(|err| err.to_string())?;
    writer
        .write_all(text.as_bytes())
        .map_err(|err| err.to_string())?;
    writer.write_all(b"\n").map_err(|err| err.to_string())?;
    writer.flush().map_err(|err| err.to_string())
}

fn read_response<R: BufRead>(reader: &mut R, expected_id: u64) -> Result<Value, String> {
    for _ in 0..256 {
        let mut line = String::new();
        let read = reader.read_line(&mut line).map_err(|err| err.to_string())?;
        if read == 0 {
            return Err(format!(
                "server closed stdout before responding to request {expected_id}"
            ));
        }
        if line.len() > 8 * 1024 * 1024 {
            return Err("JSON-RPC line exceeded 8 MiB limit".to_string());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if value.get("id").and_then(Value::as_u64) == Some(expected_id) {
            return Ok(value);
        }
    }
    Err(format!(
        "no JSON-RPC response received for request {expected_id}"
    ))
}

fn extract_tools_json(response: &Value) -> Result<String, String> {
    let tools = response
        .get("result")
        .and_then(|result| result.get("tools"))
        .ok_or_else(|| "tools/list response missing result.tools".to_string())?;
    if !tools.is_array() {
        return Err("tools/list result.tools is not an array".to_string());
    }
    serde_json::to_string(tools).map_err(|err| err.to_string())
}

// ---------------------------------------------------------------------------
// localhost HTTP transport
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedHttpUrl {
    scheme: String,
    host: String,
    port: u16,
    path: String,
    host_header: String,
}

impl ParsedHttpUrl {
    fn is_localhost(&self) -> bool {
        matches!(
            self.host.to_ascii_lowercase().as_str(),
            "localhost" | "127.0.0.1" | "::1"
        )
    }

    fn socket_addr(&self) -> SocketAddr {
        let ip = match self.host.to_ascii_lowercase().as_str() {
            "localhost" | "127.0.0.1" => IpAddr::V4(Ipv4Addr::LOCALHOST),
            _ => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        SocketAddr::new(ip, self.port)
    }
}

fn parse_http_url(url: &str) -> Result<ParsedHttpUrl, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("invalid URL '{url}'"))?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let split_at = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..split_at];
    let tail = &rest[split_at..];
    let path = if tail.starts_with('/') {
        tail.to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        "/".to_string()
    };
    if authority.is_empty() {
        return Err(format!("invalid URL '{url}': missing host"));
    }

    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped
            .find(']')
            .ok_or_else(|| format!("invalid IPv6 URL '{url}'"))?;
        let host = stripped[..end].to_string();
        let after = &stripped[end + 1..];
        let port = match after.strip_prefix(':') {
            Some(port_text) => port_text
                .parse::<u16>()
                .map_err(|_| format!("invalid port in URL '{url}'"))?,
            None => default_port,
        };
        (host, port)
    } else if let Some((host, port_text)) = authority.rsplit_once(':') {
        let port = port_text
            .parse::<u16>()
            .map_err(|_| format!("invalid port in URL '{url}'"))?;
        (host.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };

    let host_header = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
        host.clone()
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    Ok(ParsedHttpUrl {
        scheme,
        host,
        port,
        path,
        host_header,
    })
}

fn probe_http(url: &str, timeout_ms: u64) -> Result<String, String> {
    let parsed = parse_http_url(url)?;
    if !parsed.is_localhost() {
        return Err(format!(
            "refusing to probe non-localhost URL '{url}'; only localhost HTTP servers may be probed"
        ));
    }
    if parsed.scheme != "http" {
        return Err(format!(
            "unsupported scheme '{}' for probe URL '{url}'; only plain http:// is supported",
            parsed.scheme
        ));
    }
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));

    let init_response = http_post(&parsed, &initialize_request(), deadline)?
        .ok_or_else(|| "empty initialize response".to_string())?;
    if let Some(error) = init_response.get("error") {
        return Err(format!("initialize error: {error}"));
    }
    // Notification: any well-formed HTTP response is acceptable.
    let _ = http_post(&parsed, &initialized_notification(), deadline);

    let list_response = http_post(&parsed, &tools_list_request(), deadline)?
        .ok_or_else(|| "empty tools/list response".to_string())?;
    if let Some(error) = list_response.get("error") {
        return Err(format!("tools/list error: {error}"));
    }
    extract_tools_json(&list_response)
}

fn http_post(
    url: &ParsedHttpUrl,
    payload: &Value,
    deadline: Instant,
) -> Result<Option<Value>, String> {
    let now = Instant::now();
    if now >= deadline {
        return Err("probe timed out".to_string());
    }
    let remaining = deadline.saturating_duration_since(now);
    let mut stream = TcpStream::connect_timeout(&url.socket_addr(), remaining)
        .map_err(|err| format!("connect failed: {err}"))?;
    stream
        .set_read_timeout(Some(remaining))
        .map_err(|err| err.to_string())?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(|err| err.to_string())?;

    let body = serde_json::to_string(payload).map_err(|err| err.to_string())?;
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        url.path,
        url.host_header,
        body.len(),
        body
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|err| format!("write failed: {err}"))?;
    stream.flush().map_err(|err| err.to_string())?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                if raw.is_empty() {
                    return Err("timed out waiting for HTTP response".to_string());
                }
                break;
            }
            Err(err) => {
                if raw.is_empty() {
                    return Err(format!("read failed: {err}"));
                }
                break;
            }
        }
    }
    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> Result<Option<Value>, String> {
    let separator = b"\r\n\r\n";
    let header_end = raw
        .windows(separator.len())
        .position(|window| window == separator.as_slice())
        .ok_or_else(|| "malformed HTTP response: missing header terminator".to_string())?;
    let header_text = String::from_utf8_lossy(&raw[..header_end]);
    let body_bytes = &raw[header_end + separator.len()..];
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("malformed HTTP status line '{status_line}'"))?;
    if !(200..300).contains(&status_code) {
        return Err(format!("HTTP status {status_code}"));
    }
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok();
            }
        }
    }
    let body = if let Some(length) = content_length {
        if body_bytes.len() < length {
            return Err(format!(
                "truncated HTTP body: got {} of {} bytes",
                body_bytes.len(),
                length
            ));
        }
        &body_bytes[..length]
    } else {
        body_bytes
    };
    if status_code == 202 || body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    serde_json::from_slice::<Value>(body)
        .map(Some)
        .map_err(|err| format!("invalid JSON in HTTP response: {err}"))
}

// ---------------------------------------------------------------------------
// Test-only mock stdio responder used via an internal environment variable.
// ---------------------------------------------------------------------------

/// Internal mock MCP stdio responder for tests.
///
/// Modes: `ok` (default), `big` (many oversized tools), `fail` (JSON-RPC
/// error) and `hang` (never responds).
pub fn run_mock_responder(mode: &str) {
    use std::io::BufRead;
    if mode == "hang" {
        std::thread::sleep(Duration::from_secs(30));
        return;
    }
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(request) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(id) = request.get("id").cloned() else {
            // Notification: no response.
            continue;
        };
        if mode == "fail" {
            let response = json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32603, "message": "mock initialize failure" }
            });
            let _ = writeln!(out, "{response}");
            let _ = out.flush();
            continue;
        }
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "mock-mcp", "version": "0.1.0" }
                }
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": mock_tools(mode) }
            }),
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method not found: {method}") }
            }),
        };
        let _ = writeln!(out, "{response}");
        let _ = out.flush();
    }
}

fn mock_tools(mode: &str) -> Vec<Value> {
    let count = if mode == "big" { 80 } else { 2 };
    let description = if mode == "big" {
        "This mock tool inspects configuration files and returns a structured summary of discovered settings for verification purposes. "
            .repeat(14)
    } else {
        "A tiny mock tool definition used by agent-ledger probe tests.".to_string()
    };
    (0..count)
        .map(|index| {
            json!({
                "name": format!("mock_tool_{index}"),
                "description": description,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Search query used to filter results."
                        }
                    },
                    "required": ["query"]
                }
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tokenizer::CharApprox;
    use std::collections::BTreeMap;
    use std::io::Cursor;
    use std::path::PathBuf;

    #[test]
    fn parse_http_url_accepts_localhost_forms() {
        let parsed = parse_http_url("http://localhost:8123/mcp").unwrap();
        assert_eq!(parsed.host, "localhost");
        assert_eq!(parsed.port, 8123);
        assert_eq!(parsed.path, "/mcp");
        assert!(parsed.is_localhost());

        let parsed = parse_http_url("http://127.0.0.1").unwrap();
        assert_eq!(parsed.port, 80);
        assert_eq!(parsed.path, "/");
        assert!(parsed.is_localhost());

        let parsed = parse_http_url("http://[::1]:9000/x").unwrap();
        assert_eq!(parsed.host, "::1");
        assert_eq!(parsed.port, 9000);
        assert!(parsed.is_localhost());

        let parsed = parse_http_url("http://example.com/mcp").unwrap();
        assert!(!parsed.is_localhost());
    }

    #[test]
    fn probe_rejects_non_localhost_without_network_access() {
        let cfg = McpServerConfig {
            name: "remote".to_string(),
            command: None,
            args: Vec::new(),
            url: Some("http://example.com/mcp".to_string()),
            env: BTreeMap::new(),
            config_path: PathBuf::from("/tmp/mcp.json"),
        };
        let err = probe_server(&cfg, 1000, &CharApprox).expect_err("must reject remote host");
        assert!(err.contains("non-localhost"), "err: {err}");
    }

    #[test]
    fn probe_rejects_https_localhost() {
        let cfg = McpServerConfig {
            name: "tls".to_string(),
            command: None,
            args: Vec::new(),
            url: Some("https://localhost:8443/mcp".to_string()),
            env: BTreeMap::new(),
            config_path: PathBuf::from("/tmp/mcp.json"),
        };
        let err = probe_server(&cfg, 1000, &CharApprox).expect_err("https unsupported");
        assert!(err.contains("scheme"), "err: {err}");
    }

    #[test]
    fn extract_tools_json_requires_tools_array() {
        let ok = json!({"result": {"tools": [{"name": "a"}]}});
        assert_eq!(extract_tools_json(&ok).unwrap(), r#"[{"name":"a"}]"#);
        let missing = json!({"result": {}});
        assert!(extract_tools_json(&missing).is_err());
        let not_array = json!({"result": {"tools": "nope"}});
        assert!(extract_tools_json(&not_array).is_err());
    }

    #[test]
    fn parse_http_response_handles_content_length_and_status() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        let parsed = parse_http_response(response).unwrap().unwrap();
        assert_eq!(parsed["ok"], true);

        let empty = b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n";
        assert!(parse_http_response(empty).unwrap().is_none());

        let error = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n";
        assert!(parse_http_response(error).is_err());
    }

    #[test]
    fn parse_http_response_rejects_truncated_body() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}";
        assert!(parse_http_response(response).is_err());
    }

    #[test]
    fn read_response_skips_notifications_and_matches_id() {
        let script = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n";
        let mut reader = BufReader::new(Cursor::new(script.as_bytes()));
        let response = read_response(&mut reader, 2).unwrap();
        assert_eq!(response["id"], 2);
    }

    #[test]
    fn init_request_is_valid_json() {
        let request = initialize_request();
        assert_eq!(request["method"], "initialize");
        assert_eq!(request["id"], 1);
    }
}
