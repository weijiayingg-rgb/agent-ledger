# Prompt Style Guardrails

These guardrails are always loaded for every request in this fixture. They are
intentionally verbose so that the absence of `paths:` frontmatter makes the
rule exceed the 2 KiB always-on threshold.

1. Answer concisely and never pad responses with filler.
2. Prefer showing the minimal diff that solves the requested problem.
3. Cite file paths relative to the repository root.
4. Do not claim a test passed unless it was actually executed.
5. Do not invent command output, URLs, or benchmark numbers.
6. When uncertain, state the uncertainty explicitly.
7. Keep commit messages in imperative mood.
8. Avoid introducing new dependencies without justification.
9. Keep public APIs documented with comments.
10. Prefer deterministic ordering in generated reports.
11. Do not mutate user configuration while scanning.
12. Never read credential-looking files.
13. Treat malformed configuration as a partial scan, not a crash.
14. Keep outputs machine-readable when `--format json` is selected.
15. Keep the health score reproducible across identical inputs.
16. Keep cache-safety labels textual, never color-only.
17. Prefer simple solutions over clever abstractions.
18. Explain the reason behind a fix, not only the mechanics.
19. Validate paths with `PathBuf`; never hardcode separators.
20. Confirm destructive actions before taking them.
21. Keep the terminal report readable when color is disabled.
22. Keep the HTML report free of external network requests.
23. Redact the home directory in shareable artifacts by default.
24. Report token estimates with `token_source` and `tokenizer_name`.
25. Never spawn child processes unless the user opts in with `--probe-mcp`.
26. Never make network requests during a default scan.
27. Treat broken symlinks as findings instead of aborting.
28. Handle non-UTF-8 files gracefully with warnings.
29. Keep rule identifiers stable: `P-01` through `P-10`.
30. Keep the score formula documented in `config.rs`.
31. Prefer `BTreeMap` for deterministic serialized summaries.
32. Sort findings by severity, then estimated saving, then rule id.
33. Keep the Top N burning assets sorted by token count descending.
34. Include the cache hit and cache write multipliers in cost output.
35. Report MCP tool cost separately from always-on instruction cost.
36. Keep every remediation suggestion copyable from the terminal.
37. Never include session log contents in reports.
38. Never include environment variable values in reports.
39. Keep the CLI exit codes stable: 0, 1, and 2.
40. Document every user-facing flag in the README.
41. Keep the binary name `ledger`.
42. Keep the schema version at `0.1` for this release.
43. Prefer integration tests that use temporary directories.
44. Never modify files under scanned fixture directories.
45. Prefer explicit structs over untyped maps.
46. Keep all user-facing text in plain, short sentences.
47. Keep the HTML report inside a single file.
48. Keep the SVG card at exactly 1200 by 630 pixels.
49. Keep rule messages actionable and specific.
50. Review `cargo fmt --check` and `cargo clippy` before completion.
