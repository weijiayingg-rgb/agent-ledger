//! Guard tests for M5 release configuration, CI workflow and docs artifacts.

use std::fs;
use std::path::PathBuf;

fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

const TARGETS: [&str; 4] = [
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "x86_64-unknown-linux-musl",
    "x86_64-pc-windows-msvc",
];

#[test]
fn package_metadata_is_documented() {
    let manifest = fs::read_to_string(project_root().join("Cargo.toml")).unwrap();
    let parsed: toml::Value = toml::from_str(&manifest).unwrap();
    assert_eq!(parsed["package"]["name"].as_str(), Some("agent-ledger"));
    assert_eq!(parsed["package"]["license"].as_str(), Some("MIT"));
    assert!(parsed["package"]["rust-version"].as_str().is_some());
    assert_eq!(parsed["bin"][0]["name"].as_str(), Some("ledger"));
    assert!(project_root().join("LICENSE").exists());
}

#[test]
fn dist_config_declares_all_four_targets_and_checksums() {
    let dist_text = fs::read_to_string(project_root().join("dist-workspace.toml")).unwrap();
    let parsed: toml::Value = toml::from_str(&dist_text).unwrap();
    let targets: Vec<&str> = parsed["dist"]["targets"]
        .as_array()
        .expect("dist.targets array")
        .iter()
        .map(|value| value.as_str().expect("target string"))
        .collect();
    for target in TARGETS {
        assert!(targets.contains(&target), "missing target {target}");
    }
    assert_eq!(targets.len(), 4);
    assert_eq!(parsed["dist"]["checksum"].as_str(), Some("sha256"));
    let installers: Vec<&str> = parsed["dist"]["installers"]
        .as_array()
        .expect("installers array")
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    assert!(installers.contains(&"shell"));
    assert!(installers.contains(&"powershell"));
}

#[test]
fn release_workflow_builds_archives_with_sha256_checksums() {
    let release = fs::read_to_string(project_root().join(".github/workflows/release.yml")).unwrap();
    for target in TARGETS {
        assert!(
            release.contains(target),
            "release.yml missing target {target}"
        );
    }
    let lower = release.to_lowercase();
    assert!(lower.contains("tar.gz"), "missing tar.gz archives");
    assert!(lower.contains("zip"), "missing zip archive");
    assert!(lower.contains("sha256sum") || lower.contains("shasum -a 256"));
    assert!(lower.contains("get-filehash"), "missing Windows SHA-256");
    assert!(
        lower.contains("sha256sums"),
        "missing combined checksum file"
    );
}

#[test]
fn ci_workflow_runs_fmt_clippy_test_on_three_platforms() {
    let ci = fs::read_to_string(project_root().join(".github/workflows/ci.yml")).unwrap();
    for os in ["ubuntu-latest", "macos-latest", "windows-latest"] {
        assert!(ci.contains(os), "ci.yml missing {os}");
    }
    assert!(ci.contains("cargo fmt --check"));
    assert!(ci.contains("cargo clippy --all-targets -- -D warnings"));
    assert!(ci.contains("cargo test"));
}

#[test]
fn readme_covers_required_topics_and_sample_card_is_valid() {
    let readme = fs::read_to_string(project_root().join("README.md")).unwrap();
    for needle in [
        "agent-ledger",
        "ledger",
        "--card",
        "--probe-mcp",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-unknown-linux-musl",
        "x86_64-pc-windows-msvc",
        "Privacy & security",
        "Roadmap",
        "sample-card.svg",
    ] {
        assert!(readme.contains(needle), "README missing '{needle}'");
    }

    let card = fs::read_to_string(project_root().join("docs/sample-card.svg")).unwrap();
    let document = roxmltree::Document::parse(&card).expect("sample card must be valid XML");
    let root = document.root_element();
    assert_eq!(root.attribute("width"), Some("1200"));
    assert_eq!(root.attribute("height"), Some("630"));
    assert!(!card.contains("/private/tmp"));
    assert!(!card.contains("/var/folders"));
    assert!(card.contains("~/"), "sample card should use ~/ paths");
}
