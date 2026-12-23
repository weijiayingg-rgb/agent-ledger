//! Deterministic local tokenizers.
//!
//! `TiktokenCl100k` wraps `tiktoken-rs`'s `cl100k_base` vocabulary and is the
//! default. `CharApprox` is a dependency-free fallback used when the
//! tiktoken vocabulary cannot be loaded or in fast unit tests.

/// Counts tokens in text without any network or model call.
pub trait Tokenizer {
    /// Stable tokenizer name reported in outputs (e.g. `cl100k_base`).
    fn name(&self) -> &'static str;

    /// Deterministically count tokens for `text`.
    fn count(&self, text: &str) -> usize;
}

/// Default tokenizer backed by `tiktoken-rs` `cl100k_base`.
pub struct TiktokenCl100k {
    bpe: tiktoken_rs::CoreBPE,
}

impl TiktokenCl100k {
    /// Load the embedded `cl100k_base` vocabulary.
    pub fn new() -> Result<Self, String> {
        tiktoken_rs::cl100k_base()
            .map(|bpe| Self { bpe })
            .map_err(|err| format!("failed to load cl100k_base: {err}"))
    }
}

impl Tokenizer for TiktokenCl100k {
    fn name(&self) -> &'static str {
        "cl100k_base"
    }

    fn count(&self, text: &str) -> usize {
        self.bpe.encode_ordinary(text).len()
    }
}

/// Fast character-based approximation (~4 characters per token).
pub struct CharApprox;

impl Tokenizer for CharApprox {
    fn name(&self) -> &'static str {
        "char_approx"
    }

    fn count(&self, text: &str) -> usize {
        let chars = text.chars().count();
        chars.div_ceil(4)
    }
}

/// Build the default tokenizer, falling back to `CharApprox` if tiktoken
/// cannot be initialized.
pub fn default_tokenizer() -> Box<dyn Tokenizer> {
    match TiktokenCl100k::new() {
        Ok(tokenizer) => Box::new(tokenizer),
        Err(_) => Box::new(CharApprox),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn char_approx_counts_four_chars_per_token() {
        let tok = CharApprox;
        assert_eq!(tok.name(), "char_approx");
        assert_eq!(tok.count(""), 0);
        assert_eq!(tok.count("abcd"), 1);
        assert_eq!(tok.count("abcde"), 2);
    }

    #[test]
    fn cl100k_counts_known_sentence() {
        let tok = TiktokenCl100k::new().expect("cl100k_base should load");
        assert_eq!(tok.name(), "cl100k_base");
        assert_eq!(tok.count("hello world"), 2);
        assert!(tok.count("The quick brown fox jumps over the lazy dog.") > 5);
    }

    #[test]
    fn char_approx_fallback_is_deterministic() {
        let tok = default_tokenizer();
        let first = tok.count("always-on instruction");
        let second = tok.count("always-on instruction");
        assert_eq!(first, second);
        assert!(first > 0);
    }

    #[test]
    fn fixture_50kb_instruction_within_tolerance() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/large_instruction/CLAUDE.md");
        let text = std::fs::read_to_string(&fixture).expect("large_instruction fixture must exist");
        let size = text.len();
        assert!(
            (49_000..=52_000).contains(&size),
            "fixture should be ~50KB, got {size}"
        );
        let tokens = TiktokenCl100k::new()
            .expect("cl100k_base should load")
            .count(&text);
        let expected = 15_985.0;
        let low = expected * 0.85;
        let high = expected * 1.15;
        assert!(
            (tokens as f64) >= low && (tokens as f64) <= high,
            "estimated {tokens} tokens for {size} bytes, expected within [{low:.0}, {high:.0}]"
        );
    }
}
