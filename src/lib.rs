//! `agent_ledger` — read-only Context Doctor for AI agent assets.
//!
//! The crate is organized as a strict read-only pipeline:
//!
//! ```text
//! CLI -> Scan (AgentAdapters) -> Tokenize & MCP Estimate -> Rules & Score -> Report Renderers
//! ```
//!
//! Nothing in this crate writes to any agent directory. Only explicitly
//! requested `--html` / `--card` output files are ever created.

pub mod attribution;
pub mod cli;
pub mod config;
pub mod mcp;
pub mod model;
pub mod report;
pub mod rules;
pub mod scan;
pub mod security;
pub mod tokenizer;
