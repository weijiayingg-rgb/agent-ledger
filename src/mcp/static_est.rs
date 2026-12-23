//! Conservative static MCP token estimation (default tier).

use crate::config::{
    MCP_SESSION_LOG_BASE_TOKENS, MCP_SESSION_LOG_PER_TOOL_TOKENS, MCP_STATIC_BASE_TOKENS,
    MCP_STATIC_MAX_TOKENS, MCP_STATIC_TOKENS_PER_CHAR,
};
use crate::model::McpServerConfig;

/// Estimate tool-definition tokens for a configured MCP server from its
/// metadata (name, command, args, URL and env *keys* only).
///
/// The estimate is deliberately conservative and clearly labelled with
/// `token_source = "static_est"` in reports.
pub fn static_est_tokens(config: &McpServerConfig) -> usize {
    let chars = config.static_metadata_chars();
    MCP_STATIC_BASE_TOKENS
        .saturating_add(chars.saturating_mul(MCP_STATIC_TOKENS_PER_CHAR))
        .min(MCP_STATIC_MAX_TOKENS)
}

/// Estimate tool-definition tokens from a session-log observed tool count.
pub fn session_log_est_tokens(tool_count: usize) -> usize {
    MCP_SESSION_LOG_BASE_TOKENS
        .saturating_add(tool_count.saturating_mul(MCP_SESSION_LOG_PER_TOOL_TOKENS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn server(name: &str, args: &[&str]) -> McpServerConfig {
        McpServerConfig {
            name: name.to_string(),
            command: Some("node".to_string()),
            args: args.iter().map(|arg| (*arg).to_string()).collect(),
            url: None,
            env: BTreeMap::new(),
            config_path: PathBuf::from("/tmp/.mcp.json"),
        }
    }

    #[test]
    fn static_estimate_is_conservative_and_deterministic() {
        let cfg = server("demo", &["server.js"]);
        let first = static_est_tokens(&cfg);
        let second = static_est_tokens(&cfg);
        assert_eq!(first, second);
        assert!(first >= MCP_STATIC_BASE_TOKENS);
        assert!(first < 5_000);
    }

    #[test]
    fn larger_metadata_yields_larger_estimate_and_is_capped() {
        let small = server("a", &[]);
        let medium_arg = "x".repeat(500);
        let large = server("b", &[medium_arg.as_str()]);
        assert!(static_est_tokens(&large) > static_est_tokens(&small));
        let huge_arg = "x".repeat(100_000);
        let huge = server("c", &[huge_arg.as_str()]);
        assert_eq!(static_est_tokens(&huge), MCP_STATIC_MAX_TOKENS);
    }

    #[test]
    fn env_values_do_not_affect_estimate() {
        let mut with_env = server("demo", &["server.js"]);
        with_env.env.insert(
            "API".to_string(),
            "super-secret-value-do-not-count".to_string(),
        );
        let without_env = server("demo", &["server.js"]);
        // Only the env *key* counts, never the value.
        let diff = static_est_tokens(&with_env) - static_est_tokens(&without_env);
        assert_eq!(diff, 3 * MCP_STATIC_TOKENS_PER_CHAR);
        assert!(static_est_tokens(&with_env) < 3_000);
    }

    #[test]
    fn session_log_estimate_scales_with_tool_count() {
        assert_eq!(session_log_est_tokens(0), MCP_SESSION_LOG_BASE_TOKENS);
        assert_eq!(
            session_log_est_tokens(3),
            MCP_SESSION_LOG_BASE_TOKENS + 3 * MCP_SESSION_LOG_PER_TOOL_TOKENS
        );
    }
}
