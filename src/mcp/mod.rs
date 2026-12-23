//! Three-tier MCP cost attribution.
//!
//! 1. `static_est` (default): conservative estimate from config metadata.
//! 2. `session_log` (default, best-effort): read-only backfill from local
//!    Claude Code / Codex session logs.
//! 3. `probe` (opt-in `--probe-mcp`): live `initialize` + `tools/list` against
//!    a configured stdio server or a localhost HTTP server.
//!
//! Default execution spawns zero child processes and makes zero network calls.

pub mod probe;
pub mod session_log;
pub mod static_est;

use crate::model::{Asset, AssetType, ScanWarning, TokenSource};
use crate::tokenizer::Tokenizer;
use std::path::Path;

/// Attribute token estimates to every MCP server asset using the configured
/// tiers. Returns any non-fatal warnings (e.g. probe failures).
pub fn attribute_mcp(
    assets: &mut [Asset],
    home: &Path,
    probe_enabled: bool,
    timeout_ms: u64,
    tokenizer: &dyn Tokenizer,
) -> Vec<ScanWarning> {
    let index = session_log::SessionLogIndex::load(home);
    let mut warnings = Vec::new();

    for asset in assets.iter_mut() {
        if asset.asset_type != AssetType::McpServer {
            continue;
        }
        let Some(config) = asset.mcp.clone() else {
            continue;
        };

        let mut probed = false;
        if probe_enabled {
            match probe::probe_server(&config, timeout_ms, tokenizer) {
                Ok(result) => {
                    asset.est_tokens = result.tokens;
                    asset.token_source = TokenSource::McpProbe;
                    asset.tokenizer_name = result.tokenizer_name;
                    asset.estimated = false;
                    probed = true;
                }
                Err(err) => {
                    warnings.push(ScanWarning {
                        agent: asset.agent.clone(),
                        path: Some(asset.path.clone()),
                        kind: "mcp_probe_failed".to_string(),
                        message: format!(
                            "MCP probe for server '{}' failed: {err}; falling back to static estimates",
                            config.name
                        ),
                    });
                }
            }
        }
        if probed {
            continue;
        }

        if let Some(tool_count) = index.tool_count(&config.name) {
            asset.est_tokens = static_est::session_log_est_tokens(tool_count);
            asset.token_source = TokenSource::SessionLog;
            asset.tokenizer_name = "session_log_heuristic".to_string();
            asset.estimated = true;
        } else {
            asset.est_tokens = static_est::static_est_tokens(&config);
            asset.token_source = TokenSource::StaticEst;
            asset.tokenizer_name = "static_est_heuristic".to_string();
            asset.estimated = true;
        }
    }

    warnings
}
