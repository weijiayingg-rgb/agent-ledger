//! Token attribution for content assets (non-MCP).
//!
//! MCP server assets are attributed by [`crate::mcp::attribute_mcp`]; every
//! other readable content asset is tokenized locally with the selected
//! deterministic tokenizer.

use crate::model::{Asset, AssetType, LoadMode, TokenSource};
use crate::tokenizer::Tokenizer;

/// Estimate tokens for all content-bearing assets (excluding MCP servers and
/// config-only assets) and label each estimate with `token_source = "tokenizer"`.
pub fn attribute_content_tokens(assets: &mut [Asset], tokenizer: &dyn Tokenizer) {
    for asset in assets.iter_mut() {
        if asset.asset_type == AssetType::McpServer {
            continue;
        }
        if asset.load_mode == LoadMode::ConfigOnly {
            continue;
        }
        let Some(content) = asset.content.as_deref() else {
            continue;
        };
        asset.est_tokens = tokenizer.count(content);
        asset.token_source = TokenSource::Tokenizer;
        asset.tokenizer_name = tokenizer.name().to_string();
        asset.estimated = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tokenizer::CharApprox;

    #[test]
    fn attributes_tokens_to_content_assets_only() {
        let content = "abcd efgh ijkl mnop";
        let mut assets = vec![
            Asset {
                id: "a".into(),
                agent: "claude_code".into(),
                asset_type: AssetType::Instruction,
                name: "CLAUDE.md".into(),
                path: "/tmp/CLAUDE.md".into(),
                load_mode: LoadMode::AlwaysOn,
                enabled: true,
                source: crate::model::SourceKind::Regular,
                size_bytes: content.len() as u64,
                sha256: None,
                mtime: None,
                est_tokens: 0,
                token_source: TokenSource::None,
                tokenizer_name: "none".into(),
                estimated: false,
                duplicate: false,
                content: Some(content.into()),
                mcp: None,
            },
            Asset {
                id: "b".into(),
                agent: "claude_code".into(),
                asset_type: AssetType::Config,
                name: "settings.json".into(),
                path: "/tmp/settings.json".into(),
                load_mode: LoadMode::ConfigOnly,
                enabled: true,
                source: crate::model::SourceKind::Regular,
                size_bytes: 2,
                sha256: None,
                mtime: None,
                est_tokens: 0,
                token_source: TokenSource::None,
                tokenizer_name: "none".into(),
                estimated: false,
                duplicate: false,
                content: Some("{}".into()),
                mcp: None,
            },
            Asset {
                id: "c".into(),
                agent: "claude_code".into(),
                asset_type: AssetType::McpServer,
                name: "demo".into(),
                path: "/tmp/.mcp.json".into(),
                load_mode: LoadMode::AlwaysOn,
                enabled: true,
                source: crate::model::SourceKind::Regular,
                size_bytes: 0,
                sha256: None,
                mtime: None,
                est_tokens: 0,
                token_source: TokenSource::None,
                tokenizer_name: "none".into(),
                estimated: false,
                duplicate: false,
                content: Some("should be ignored".into()),
                mcp: None,
            },
        ];
        attribute_content_tokens(&mut assets, &CharApprox);
        assert_eq!(assets[0].est_tokens, 5);
        assert_eq!(assets[0].token_source, TokenSource::Tokenizer);
        assert_eq!(assets[0].tokenizer_name, "char_approx");
        assert!(assets[0].estimated);
        assert_eq!(assets[1].est_tokens, 0);
        assert_eq!(assets[1].token_source, TokenSource::None);
        assert_eq!(assets[2].est_tokens, 0);
        assert_eq!(assets[2].token_source, TokenSource::None);
    }
}
