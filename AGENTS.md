# Repository Guidelines (`zapret-rs`)

This file gives contributors and AI coding agents a self-contained reference for building, testing, and preserving architectural hygiene in `zapret-rs`.

## Verification Checklist

Run formatting first whenever Rust files change, then run the full lint, feature, duplication, and test checks:

```bash
cargo +nightly fmt
cargo +nightly fmt --check
cargo clippy --all-targets -- -D warnings
cargo clippy --target x86_64-pc-windows-gnu --lib --bins -- -D warnings
cargo check --no-default-features
cargo nextest run
jscpd --no-tips
```

If an automated check flags duplication (`jscpd --baseline-from-ref origin/main --fail-on-new-clones` verifies zero new clones relative to `origin/main`), extract shared helpers rather than copying code. Note that 5 capability-gated integration tests (`tests/nfqws2_cli.rs`, `tests/strat_finder_privs.rs`, `tests/rawsend_live.rs`) are marked `#[ignore]` and require an elevated network namespace (`unshare -r -n`).

## Structural & Coding Rules

- **Enforced automatically by [tests/repo_hygiene.rs](tests/repo_hygiene.rs) (`cargo nextest run`):**
  - Keep every non-exempt source file under `src/` at `<= 450` logical code lines and every test file under `tests/` at `<= 500`.
  - Keep `src/**/mod.rs` files as pure module/re-export facades (`pub mod`, `pub use`, `#[cfg(...)]`, comments).
  - Keep `src/` free of `#[cfg(test)]`, `#[test]`, `.unwrap(`, and `.expect(`.
  - Keep inline `styled_key_hints` bars out of tab content renderers (bindings live in [src/tui/keybinds/mod.rs](src/tui/keybinds/mod.rs)).
- **Formatting & complexity limits:** [rustfmt.toml](rustfmt.toml) configures Allman braces and `chain_width = 15`; [clippy.toml](clippy.toml) caps cognitive complexity at `15` and function length at `200` lines alongside [Cargo.toml](Cargo.toml) lints.
- **Documentation & tests:** Document functions, structs, and `use` imports with `///` comments, place all tests under `tests/`, and keep [docs/architecture/](docs/architecture/README.md) plus [CHANGELOG.md](CHANGELOG.md) aligned with architectural changes.
