//! Command-line interface for `ledger`.
//!
//! Default (no subcommand) is equivalent to `ledger doctor`. Exit codes:
//! `0` ok / no Critical findings (or `--no-fail-on-critical`), `1` runtime
//! error, `2` one or more Critical findings.

use crate::config::Config;
use crate::model::{Report, Severity};
use crate::report::{self, card_svg, html, json, terminal};
use crate::scan::ScanContext;
use crate::security::default_home;
use crate::tokenizer::default_tokenizer;
use clap::{Parser, Subcommand, ValueEnum};
use std::fs;
use std::path::{Path, PathBuf};

/// Read-only Context Doctor for AI agent assets.
#[derive(Parser, Debug)]
#[command(
    name = "ledger",
    version,
    about = "Read-only Context Doctor for AI agent assets (Claude Code, Codex, Antigravity, Cursor)",
    long_about = None
)]
pub struct Cli {
    /// Subcommand (default: doctor).
    #[command(subcommand)]
    pub command: Option<Commands>,

    /// Project working directory to scan.
    #[arg(long, global = true, value_name = "PATH")]
    pub cwd: Option<PathBuf>,

    /// Scan only agent home directories, skipping `<cwd>` assets.
    #[arg(long, global = true)]
    pub global_only: bool,

    /// Restrict scanning to one or more agents (claude_code, codex, antigravity, cursor).
    #[arg(long, global = true, value_name = "NAME")]
    pub agent: Vec<String>,

    /// Output format.
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Write a self-contained HTML report to this path.
    #[arg(long, global = true, value_name = "PATH")]
    pub html: Option<PathBuf>,

    /// Write a redacted 1200x630 SVG share card to this path.
    #[arg(long, global = true, value_name = "PATH")]
    pub card: Option<PathBuf>,

    /// Opt in to live MCP probing (`initialize` + `tools/list`, 5s timeout).
    #[arg(long, global = true)]
    pub probe_mcp: bool,

    /// Always exit 0 even when Critical findings exist.
    #[arg(long, global = true)]
    pub no_fail_on_critical: bool,

    /// Do not redact the home directory from output paths.
    #[arg(long, global = true)]
    pub no_redact: bool,
}

/// Available subcommands.
#[derive(Debug, Clone, Subcommand, PartialEq, Eq)]
pub enum Commands {
    /// Discover agent assets (read-only).
    Scan,
    /// Show fixed-prefix token cost breakdown and cache model.
    Cost,
    /// Run all static rules and render the health report (default).
    Doctor,
    /// List the static rules P-01..P-10.
    Rules,
}

/// Output format selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
}

/// Execute the CLI and return the process exit code.
pub fn run(cli: Cli) -> Result<i32, String> {
    let command = cli.command.clone().unwrap_or(Commands::Doctor);

    if command == Commands::Rules {
        match cli.format {
            OutputFormat::Text => {
                print!("{}", terminal::render_rules(terminal::Style::detect()));
            }
            OutputFormat::Json => {
                println!("{}", json::render_rules()?);
            }
        }
        return Ok(0);
    }

    let home = default_home()
        .ok_or_else(|| "cannot determine home directory (set HOME or USERPROFILE)".to_string())?;
    let cwd = match &cli.cwd {
        Some(path) => path.clone(),
        None => std::env::current_dir()
            .map_err(|err| format!("cannot determine current directory: {err}"))?,
    };
    if !cwd.is_dir() {
        return Err(format!("--cwd '{}' is not a directory", cwd.display()));
    }

    let agents = if cli.agent.is_empty() {
        None
    } else {
        Some(cli.agent.clone())
    };
    let ctx = ScanContext::new(home.clone(), cwd, cli.global_only, agents);
    let config = Config::default();
    let tokenizer = default_tokenizer();
    let analysis = report::analyze(&ctx, cli.probe_mcp, tokenizer.as_ref(), &config)?;
    let command_name = match command {
        Commands::Doctor => "doctor",
        Commands::Scan => "scan",
        Commands::Cost => "cost",
        Commands::Rules => "rules",
    };
    let mut report = report::build_report(command_name, analysis, report::now_rfc3339());
    if !cli.no_redact {
        report::redact_report(&mut report, &home);
    }

    match command {
        Commands::Doctor => {
            match cli.format {
                OutputFormat::Text => print!("{}", terminal::render_doctor(&report)),
                OutputFormat::Json => println!("{}", json::render_report(&report)?),
            }
            write_optional_exports(&report, cli.html.as_deref(), cli.card.as_deref())?;
            let has_critical = report
                .findings
                .iter()
                .any(|finding| finding.severity == Severity::Critical);
            if has_critical && !cli.no_fail_on_critical {
                Ok(2)
            } else {
                Ok(0)
            }
        }
        Commands::Scan => {
            match cli.format {
                OutputFormat::Text => print!("{}", terminal::render_scan(&report)),
                OutputFormat::Json => println!("{}", json::render_scan(&report)?),
            }
            write_optional_exports(&report, cli.html.as_deref(), cli.card.as_deref())?;
            Ok(0)
        }
        Commands::Cost => {
            match cli.format {
                OutputFormat::Text => print!("{}", terminal::render_cost(&report)),
                OutputFormat::Json => println!("{}", json::render_cost(&report)?),
            }
            write_optional_exports(&report, cli.html.as_deref(), cli.card.as_deref())?;
            Ok(0)
        }
        Commands::Rules => Ok(0),
    }
}

fn write_optional_exports(
    report: &Report,
    html_path: Option<&Path>,
    card_path: Option<&Path>,
) -> Result<(), String> {
    if let Some(path) = html_path {
        let content = html::render_html(report);
        fs::write(path, content)
            .map_err(|err| format!("failed to write HTML report to '{}': {err}", path.display()))?;
    }
    if let Some(path) = card_path {
        let content = card_svg::render_card(report);
        fs::write(path, content)
            .map_err(|err| format!("failed to write SVG card to '{}': {err}", path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn default_command_is_doctor() {
        let cli = Cli::parse_from(["ledger"]);
        assert!(cli.command.is_none());
        assert_eq!(cli.format, OutputFormat::Text);
    }

    #[test]
    fn parses_all_flags() {
        let cli = Cli::parse_from([
            "ledger",
            "doctor",
            "--cwd",
            "/tmp/x",
            "--global-only",
            "--agent",
            "codex",
            "--agent",
            "cursor",
            "--format",
            "json",
            "--html",
            "/tmp/r.html",
            "--card",
            "/tmp/c.svg",
            "--probe-mcp",
            "--no-fail-on-critical",
            "--no-redact",
        ]);
        assert_eq!(cli.command, Some(Commands::Doctor));
        assert_eq!(cli.cwd, Some(PathBuf::from("/tmp/x")));
        assert!(cli.global_only);
        assert_eq!(cli.agent, vec!["codex", "cursor"]);
        assert_eq!(cli.format, OutputFormat::Json);
        assert_eq!(cli.html, Some(PathBuf::from("/tmp/r.html")));
        assert_eq!(cli.card, Some(PathBuf::from("/tmp/c.svg")));
        assert!(cli.probe_mcp);
        assert!(cli.no_fail_on_critical);
        assert!(cli.no_redact);
    }
}
