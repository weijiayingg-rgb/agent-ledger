//! Security primitives: credential deny-list and `$HOME` path redaction.
//!
//! The deny-list is deliberately filename-based and conservative: matching
//! files are skipped *before* any open/read call, so their bytes are never
//! read, hashed, tokenized or rendered.

use std::path::Path;

/// Filename tokens that identify likely credential files.
const CREDENTIAL_CONTAINS: [&str; 3] = ["secret", "key", "token"];
/// Filename prefixes that identify likely credential files.
const CREDENTIAL_PREFIXES: [&str; 3] = [".env.", "credentials", "id_rsa"];
/// Filename suffixes that identify likely credential files.
const CREDENTIAL_SUFFIXES: [&str; 1] = [".pem"];

/// Return `true` when a path's file name matches the credential deny-list.
///
/// Patterns (case-insensitive): `.env`, `.env.*`, `*secret*`, `*key*`,
/// `*token*`, `credentials*`, `*.pem`, `id_rsa*`.
pub fn is_credential_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lowered = name.to_lowercase();
    if lowered == ".env" {
        return true;
    }
    if CREDENTIAL_PREFIXES
        .iter()
        .any(|prefix| lowered.starts_with(prefix))
    {
        return true;
    }
    if CREDENTIAL_SUFFIXES
        .iter()
        .any(|suffix| lowered.ends_with(suffix))
    {
        return true;
    }
    CREDENTIAL_CONTAINS
        .iter()
        .any(|needle| lowered.contains(needle))
}

/// Return `true` when either the link name or its resolved target name matches
/// the credential deny-list.
pub fn is_credential_link(link_path: &Path, resolved_target: Option<&Path>) -> bool {
    if is_credential_path(link_path) {
        return true;
    }
    resolved_target.is_some_and(is_credential_path)
}

/// Normalize path separators to POSIX `/`.
pub fn normalize_separators(raw: &str) -> String {
    raw.replace('\\', "/")
}

/// Replace the user's home directory with `~` and normalize separators to `/`.
///
/// * `home = Some("/Users/alice")`, path `/Users/alice/.claude/CLAUDE.md`
///   becomes `~/.claude/CLAUDE.md`.
/// * Paths outside `home` are returned in normalized POSIX form unchanged.
pub fn redact_path(path: &Path, home: Option<&Path>) -> String {
    let normalized = normalize_separators(&path.to_string_lossy());
    let Some(home) = home else {
        return normalized;
    };
    let home_norm = normalize_separators(&home.to_string_lossy());
    let home_trimmed = home_norm.trim_end_matches('/');
    if home_trimmed.is_empty() {
        return normalized;
    }

    let matches = if cfg!(windows) {
        normalized.len() >= home_trimmed.len()
            && normalized[..home_trimmed.len()].eq_ignore_ascii_case(home_trimmed)
    } else {
        normalized.starts_with(home_trimmed)
    };
    if !matches {
        return normalized;
    }
    let rest = &normalized[home_trimmed.len()..];
    if rest.is_empty() {
        "~".to_string()
    } else if rest.starts_with('/') {
        format!("~{rest}")
    } else if cfg!(windows) && rest.starts_with('\\') {
        format!("~/{}", rest.trim_start_matches('\\'))
    } else {
        // e.g. `/Users/alice2` must not be redacted to `~2`.
        normalized
    }
}

/// Resolve the home directory.
///
/// The `AGENT_LEDGER_HOME` environment variable overrides the OS home
/// directory when set to a non-empty path (useful for hermetic tests and
/// sandboxed scans); otherwise `dirs::home_dir()` is used.
pub fn default_home() -> Option<std::path::PathBuf> {
    if let Some(value) = std::env::var_os("AGENT_LEDGER_HOME") {
        if !value.is_empty() {
            return Some(std::path::PathBuf::from(value));
        }
    }
    dirs::home_dir()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn deny_list_matches_spec_patterns() {
        for name in [
            ".env",
            ".env.local",
            ".env.production",
            "my-secret.txt",
            "api-key.json",
            "ACCESS_TOKEN.md",
            "credentials.json",
            "id_rsa",
            "id_rsa.pub",
            "cert.pem",
        ] {
            assert!(
                is_credential_path(&PathBuf::from("/tmp").join(name)),
                "{name} should be denied"
            );
        }
    }

    #[test]
    fn deny_list_allows_normal_assets() {
        for name in [
            "CLAUDE.md",
            "AGENTS.md",
            "SKILL.md",
            "MEMORY.md",
            "rules.md",
            "config.toml",
            ".mcp.json",
        ] {
            assert!(
                !is_credential_path(&PathBuf::from("/tmp").join(name)),
                "{name} should be allowed"
            );
        }
    }

    #[test]
    fn redact_home_to_tilde_posix() {
        let home = PathBuf::from("/Users/alice");
        let path = PathBuf::from("/Users/alice/.claude/CLAUDE.md");
        assert_eq!(redact_path(&path, Some(&home)), "~/.claude/CLAUDE.md");
        assert_eq!(redact_path(&home, Some(&home)), "~");
    }

    #[test]
    fn redact_does_not_touch_sibling_prefix() {
        let home = PathBuf::from("/Users/alice");
        let path = PathBuf::from("/Users/alice2/CLAUDE.md");
        assert_eq!(redact_path(&path, Some(&home)), "/Users/alice2/CLAUDE.md");
    }

    #[test]
    fn redact_normalizes_windows_separators() {
        let home = PathBuf::from("C:\\Users\\alice");
        let path = PathBuf::from("C:\\Users\\alice\\.claude\\CLAUDE.md");
        let redacted = redact_path(&path, Some(&home));
        assert!(redacted.starts_with("~/"));
        assert!(!redacted.contains('\\'));
    }
}
