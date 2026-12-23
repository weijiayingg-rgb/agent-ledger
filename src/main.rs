//! `ledger` — read-only Context Doctor for AI agent assets.

use clap::Parser;

fn main() {
    // Internal test hook: lets probe tests spawn this binary as a tiny mock
    // stdio MCP responder without shipping an extra helper binary.
    if let Some(mode) = std::env::var_os("AGENT_LEDGER_INTERNAL_MOCK_MCP") {
        agent_ledger::mcp::probe::run_mock_responder(&mode.to_string_lossy());
        return;
    }

    let cli = agent_ledger::cli::Cli::parse();
    match agent_ledger::cli::run(cli) {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }
}
