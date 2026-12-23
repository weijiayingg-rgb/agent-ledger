//! End-to-end CLI tests (milestone M4): exit codes, JSON schema, NO_COLOR,
//! self-contained HTML and redacted SVG card.

use assert_cmd::Command;
use serde_json::Value;
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn ledger(home: &Path, current_dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("ledger").expect("ledger binary");
    cmd.env("HOME", home)
        .env("USERPROFILE", home)
        .env("AGENT_LEDGER_HOME", home)
        .current_dir(current_dir);
    cmd
}

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let file_type = entry.file_type().unwrap();
        let to = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir(&entry.path(), &to);
        } else if file_type.is_file() {
            std::fs::copy(entry.path(), to).unwrap();
        }
    }
}

fn parse_stdout(output: &std::process::Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("stdout must be valid JSON")
}

#[test]
fn doctor_codex_truncated_exits_2_by_default_and_shows_critical() {
    let root = fixture("codex_truncated");
    let cwd = root.join("cwd");
    let output = ledger(&root.join("home"), &cwd)
        .args(["doctor", "--cwd"])
        .arg(&cwd)
        .assert()
        .code(2)
        .get_output()
        .clone();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("[CRITICAL]"));
    assert!(stdout.contains("P-03"));
    assert!(stdout.contains("safe_anytime"));
    assert!(stdout.contains("Health score:"));
    assert!(!stdout.contains('\x1b'));
}

#[test]
fn no_fail_on_critical_exits_0_but_still_shows_critical() {
    let root = fixture("codex_truncated");
    let cwd = root.join("cwd");
    let output = ledger(&root.join("home"), &cwd)
        .args(["doctor", "--cwd"])
        .arg(&cwd)
        .arg("--no-fail-on-critical")
        .assert()
        .code(0)
        .get_output()
        .clone();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("[CRITICAL]"));
    assert!(stdout.contains("P-03"));
}

#[test]
fn default_no_subcommand_is_doctor_json_with_schema_version() {
    let root = fixture("codex_truncated");
    let cwd = root.join("cwd");
    let output = ledger(&root.join("home"), &cwd)
        .args(["--cwd"])
        .arg(&cwd)
        .args(["--format", "json"])
        .assert()
        .code(2)
        .get_output()
        .clone();
    let json = parse_stdout(&output);
    assert_eq!(json["schema_version"], "0.1");
    for key in [
        "assets",
        "summary",
        "findings",
        "score",
        "warnings",
        "generated_at",
    ] {
        assert!(json.get(key).is_some(), "missing top-level key {key}");
    }
    assert!(json["generated_at"].is_string());
    assert!(json["assets"].is_array());
    assert!(json["findings"].as_array().unwrap().iter().any(|f| {
        f["rule_id"] == "P-03" && f["severity"] == "critical" && f["cache_safety"] == "safe_anytime"
    }));
    assert!(json["score"]["score"].is_u64());
    assert!(["A", "B", "C", "D", "F"].contains(&json["score"]["grade"].as_str().unwrap()));
    assert!(json["score"]["deductions"].is_array());
    let score = json["score"]["score"].as_u64().unwrap();
    assert!(score < 100);
}

#[test]
fn doctor_json_is_reproducible_for_score_and_findings() {
    let root = fixture("claude_basic");
    let cwd = root.join("cwd");
    let run = || {
        ledger(&root.join("home"), &cwd)
            .args(["doctor", "--cwd"])
            .arg(&cwd)
            .args(["--format", "json", "--no-fail-on-critical"])
            .assert()
            .code(0)
            .get_output()
            .clone()
    };
    let first = parse_stdout(&run());
    let second = parse_stdout(&run());
    assert_eq!(
        serde_json::to_string(&first["score"]).unwrap(),
        serde_json::to_string(&second["score"]).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&first["findings"]).unwrap(),
        serde_json::to_string(&second["findings"]).unwrap()
    );
    assert_eq!(
        first["summary"]["total_always_on_tokens"],
        second["summary"]["total_always_on_tokens"]
    );
}

#[test]
fn no_color_disables_ansi_and_keeps_text_labels() {
    let root = fixture("claude_basic");
    let cwd = root.join("cwd");
    let output = ledger(&root.join("home"), &cwd)
        .env("NO_COLOR", "1")
        .args(["doctor", "--cwd"])
        .arg(&cwd)
        .assert()
        .code(0)
        .get_output()
        .clone();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains('\x1b'), "ANSI escape found under NO_COLOR");
    assert!(stdout.contains("Health score:"));
    assert!(stdout.contains("Grade:"));
    assert!(stdout.contains("Top burning assets"));
    assert!(stdout.contains("Findings"));
    assert!(stdout.contains("Score deductions"));
    assert!(stdout.contains("cache_safety:"));
    assert!(
        stdout.contains("session_boundary_only") || stdout.contains("safe_anytime"),
        "expected text cache-safety labels"
    );
}

#[test]
fn cost_json_includes_required_breakdown() {
    let root = fixture("claude_basic");
    let cwd = root.join("cwd");
    let output = ledger(&root.join("home"), &cwd)
        .args(["cost", "--cwd"])
        .arg(&cwd)
        .args(["--format", "json"])
        .assert()
        .code(0)
        .get_output()
        .clone();
    let json = parse_stdout(&output);
    assert_eq!(json["schema_version"], "0.1");
    let summary = &json["summary"];
    assert!(summary["total_always_on_tokens"].as_u64().unwrap() > 0);
    let by_agent = summary["by_agent"].as_object().unwrap();
    assert!(by_agent.contains_key("claude_code"));
    assert!(by_agent.contains_key("codex"));
    let by_type = summary["by_asset_type"].as_object().unwrap();
    assert!(by_type.contains_key("A-01"));
    assert!(by_type.contains_key("A-03"));

    let top = summary["top_assets"].as_array().unwrap();
    assert!(!top.is_empty());
    assert!(top.len() <= 10);
    let tokens: Vec<u64> = top
        .iter()
        .map(|entry| entry["est_tokens"].as_u64().unwrap())
        .collect();
    assert!(
        tokens.windows(2).all(|pair| pair[0] >= pair[1]),
        "top assets must be sorted descending: {tokens:?}"
    );

    let cache = &summary["cache_model"];
    assert_eq!(cache["hit_multiplier"].as_f64().unwrap(), 0.05);
    assert_eq!(cache["write_multiplier"].as_f64().unwrap(), 1.25);
    assert!(cache["note"].as_str().unwrap().contains("25x"));

    // Text output should mention the same cost model.
    let text = ledger(&root.join("home"), &cwd)
        .args(["cost", "--cwd"])
        .arg(&cwd)
        .assert()
        .code(0)
        .get_output()
        .clone();
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("Total always-on fixed-prefix tokens"));
    assert!(text.contains("cache hit: 0.05x"));
    assert!(text.contains("cache write/miss: 1.25x"));
}

#[test]
fn scan_json_lists_assets_and_never_leaks_credentials() {
    let root = fixture("claude_basic");
    let cwd = root.join("cwd");
    let output = ledger(&root.join("home"), &cwd)
        .args(["scan", "--cwd"])
        .arg(&cwd)
        .args(["--format", "json"])
        .assert()
        .code(0)
        .get_output()
        .clone();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("FIXTURE_SECRET_SENTINEL"));
    let json = parse_stdout(&output);
    assert_eq!(json["schema_version"], "0.1");
    let assets = json["assets"].as_array().unwrap();
    assert!(!assets.is_empty());
    assert!(assets.iter().any(|a| {
        a["agent"] == "claude_code"
            && a["asset_type"] == "A-01"
            && a["name"] == "CLAUDE.md"
            && a["load_mode"] == "always_on"
    }));
    assert!(assets.iter().any(|a| {
        a["agent"] == "claude_code"
            && a["asset_type"] == "A-02"
            && a["name"] == "on-demand-rust.md"
            && a["load_mode"] == "on_demand"
    }));
    for asset in assets {
        let path = asset["path"].as_str().unwrap();
        assert!(!path.contains("token-config.md"));
        assert!(!path.ends_with(".env"));
    }
    assert!(json["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["kind"] == "credential_skipped"));
}

#[test]
fn html_report_is_self_contained_and_redacts_home() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    copy_dir(&fixture("codex_truncated/cwd"), &home.join("cwd"));
    let html_path = tmp.path().join("report.html");

    ledger(&home, &home.join("cwd"))
        .args(["doctor", "--cwd"])
        .arg(home.join("cwd"))
        .arg("--no-fail-on-critical")
        .arg("--html")
        .arg(&html_path)
        .assert()
        .code(0);

    let html = std::fs::read_to_string(&html_path).expect("html report written");
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("<svg"));
    assert!(html.contains("<style>"));
    assert!(html.contains("P-03"));
    assert!(html.contains("Health Report"));
    for forbidden in ["<script", "<link", "<img", "http://", "https://"] {
        assert!(
            !html.to_lowercase().contains(forbidden),
            "HTML must not contain external reference '{forbidden}'"
        );
    }
    let home_str = home.to_string_lossy();
    assert!(
        !html.contains(home_str.as_ref()),
        "HTML must redact the home directory"
    );
    assert!(html.contains("~/cwd/AGENTS.md"), "expected redacted path");

    // --no-redact keeps raw paths.
    let raw_path = tmp.path().join("report-raw.html");
    ledger(&home, &home.join("cwd"))
        .args(["doctor", "--cwd"])
        .arg(home.join("cwd"))
        .arg("--no-fail-on-critical")
        .arg("--no-redact")
        .arg("--html")
        .arg(&raw_path)
        .assert()
        .code(0);
    let raw_html = std::fs::read_to_string(&raw_path).expect("raw html report written");
    assert!(raw_html.contains(home_str.as_ref()));
}

#[test]
fn svg_card_is_valid_1200x630_and_redacts_home() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    copy_dir(&fixture("codex_truncated/cwd"), &home.join("cwd"));
    let card_path = tmp.path().join("card.svg");

    ledger(&home, &home.join("cwd"))
        .args(["doctor", "--cwd"])
        .arg(home.join("cwd"))
        .arg("--no-fail-on-critical")
        .arg("--card")
        .arg(&card_path)
        .assert()
        .code(0);

    let svg = std::fs::read_to_string(&card_path).expect("svg card written");
    assert!(!svg.contains('\x1b'));
    let document = roxmltree::Document::parse(&svg).expect("card must be valid XML");
    let root = document.root_element();
    assert_eq!(root.tag_name().name(), "svg");
    assert_eq!(root.attribute("width"), Some("1200"));
    assert_eq!(root.attribute("height"), Some("630"));
    let home_str = home.to_string_lossy();
    assert!(
        !svg.contains(home_str.as_ref()),
        "card must not contain the literal HOME path"
    );
    assert!(
        svg.contains("~/cwd/AGENTS.md"),
        "expected POSIX redacted path"
    );
    assert!(svg.contains("P-03"));
    assert!(svg.contains("CRITICAL ALERTS"));
    assert!(svg.contains("GRADE"));
    assert!(svg.contains("FIXED PREFIX TOKENS"));
    assert!(svg.contains("TOP 3 BURNERS"));

    // --no-redact keeps the raw path.
    let raw_card = tmp.path().join("card-raw.svg");
    ledger(&home, &home.join("cwd"))
        .args(["doctor", "--cwd"])
        .arg(home.join("cwd"))
        .arg("--no-fail-on-critical")
        .arg("--no-redact")
        .arg("--card")
        .arg(&raw_card)
        .assert()
        .code(0);
    let raw_svg = std::fs::read_to_string(&raw_card).expect("raw svg card written");
    roxmltree::Document::parse(&raw_svg).expect("raw card must still be valid XML");
    assert!(raw_svg.contains(home_str.as_ref()));
}

#[test]
fn card_renders_top_burners_for_claude_basic() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    copy_dir(&fixture("claude_basic/home"), &home);
    copy_dir(&fixture("claude_basic/cwd"), &home.join("cwd"));
    let card_path = tmp.path().join("card.svg");

    ledger(&home, &home.join("cwd"))
        .args(["doctor", "--cwd"])
        .arg(home.join("cwd"))
        .arg("--no-fail-on-critical")
        .arg("--card")
        .arg(&card_path)
        .assert()
        .code(0);

    let svg = std::fs::read_to_string(&card_path).expect("svg card written");
    let document = roxmltree::Document::parse(&svg).expect("valid XML");
    assert_eq!(document.root_element().attribute("width"), Some("1200"));
    let home_str = home.to_string_lossy();
    assert!(!svg.contains(home_str.as_ref()));
    assert!(svg.contains("TOP 3 BURNERS"));
    assert!(svg.contains("~/"), "card should show ~/ paths");
    assert!(svg.contains("None — no critical findings"));
}

#[test]
fn rules_subcommand_lists_all_ten_rules_text_and_json() {
    let root = fixture("claude_basic");
    let output = ledger(&root.join("home"), &root.join("cwd"))
        .args(["rules"])
        .assert()
        .code(0)
        .get_output()
        .clone();
    let text = String::from_utf8_lossy(&output.stdout);
    for index in 1..=10 {
        assert!(text.contains(&format!("P-{index:02}")));
    }
    assert!(text.contains("session_boundary_only"));

    let output = ledger(&root.join("home"), &root.join("cwd"))
        .args(["rules", "--format", "json"])
        .assert()
        .code(0)
        .get_output()
        .clone();
    let json = parse_stdout(&output);
    assert_eq!(json["schema_version"], "0.1");
    let rules = json["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 10);
    assert_eq!(rules[0]["id"], "P-01");
    assert_eq!(rules[4]["id"], "P-05");
    assert_eq!(rules[4]["cache_safety"], "session_boundary_only");
}

#[test]
fn agent_filter_and_global_only_flags_work() {
    let root = fixture("claude_basic");
    let cwd = root.join("cwd");
    let output = ledger(&root.join("home"), &cwd)
        .args(["scan", "--cwd"])
        .arg(&cwd)
        .args(["--agent", "codex", "--format", "json"])
        .assert()
        .code(0)
        .get_output()
        .clone();
    let json = parse_stdout(&output);
    let assets = json["assets"].as_array().unwrap();
    assert!(!assets.is_empty());
    assert!(assets.iter().all(|a| a["agent"] == "codex"));

    let output = ledger(&root.join("home"), &cwd)
        .args(["scan", "--cwd"])
        .arg(&cwd)
        .args(["--global-only", "--format", "json"])
        .assert()
        .code(0)
        .get_output()
        .clone();
    let json = parse_stdout(&output);
    let assets = json["assets"].as_array().unwrap();
    assert!(!assets.is_empty());
    let cwd_str = cwd.to_string_lossy();
    for asset in assets {
        let path = asset["path"].as_str().unwrap();
        assert!(
            !path.starts_with(cwd_str.as_ref()),
            "project asset leaked with --global-only: {path}"
        );
    }
}

#[test]
fn probe_mcp_flag_attributes_via_mock_server_and_falls_back_on_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let cwd = home.join("cwd");
    std::fs::create_dir_all(&cwd).unwrap();
    let ledger_bin = env!("CARGO_BIN_EXE_ledger");

    let ok_config = serde_json::json!({
        "mcpServers": {
            "mock-ok": {
                "command": ledger_bin,
                "args": [],
                "env": { "AGENT_LEDGER_INTERNAL_MOCK_MCP": "ok" }
            }
        }
    });
    std::fs::write(cwd.join(".mcp.json"), ok_config.to_string()).unwrap();

    let output = ledger(&home, &cwd)
        .args(["doctor", "--cwd"])
        .arg(&cwd)
        .args(["--format", "json", "--probe-mcp", "--no-fail-on-critical"])
        .assert()
        .code(0)
        .get_output()
        .clone();
    let json = parse_stdout(&output);
    let mcp = json["assets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["asset_type"] == "A-03")
        .expect("mcp asset");
    assert_eq!(mcp["name"], "mock-ok");
    assert_eq!(mcp["token_source"], "mcp_probe");
    assert_eq!(mcp["estimated"], false);
    assert!(mcp["est_tokens"].as_u64().unwrap() > 0);

    // Failing probe falls back to static_est with a warning.
    let fail_config = serde_json::json!({
        "mcpServers": {
            "mock-fail": {
                "command": ledger_bin,
                "args": [],
                "env": { "AGENT_LEDGER_INTERNAL_MOCK_MCP": "fail" }
            }
        }
    });
    std::fs::write(cwd.join(".mcp.json"), fail_config.to_string()).unwrap();
    let output = ledger(&home, &cwd)
        .args(["doctor", "--cwd"])
        .arg(&cwd)
        .args(["--format", "json", "--probe-mcp", "--no-fail-on-critical"])
        .assert()
        .code(0)
        .get_output()
        .clone();
    let json = parse_stdout(&output);
    let mcp = json["assets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["asset_type"] == "A-03")
        .expect("mcp asset");
    assert_eq!(mcp["token_source"], "static_est");
    assert_eq!(mcp["estimated"], true);
    assert!(json["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["kind"] == "mcp_probe_failed"));
}

#[test]
fn runtime_errors_exit_with_code_1() {
    let root = fixture("claude_basic");
    let output = ledger(&root.join("home"), &root.join("cwd"))
        .args(["doctor", "--cwd", "/definitely/not/a/real/directory"])
        .assert()
        .code(1)
        .get_output()
        .clone();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("error:"));

    let output = ledger(&root.join("home"), &root.join("cwd"))
        .args(["scan", "--agent", "nope"])
        .assert()
        .code(1)
        .get_output()
        .clone();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unknown agent"));
}
