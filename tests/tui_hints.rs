//! Unit and contract tests for `config/hints.toml`, `HintCatalog` overrides, and `{key:...}` placeholders.

#![cfg(feature = "tui")]

/// Temporary filesystem directory helper for testing `~/.config/zapret-rs/hints.toml` overrides.
use std::fs;
/// Monotonic counter keeping temporary override directories isolated across parallel tests.
use std::sync::atomic::{AtomicU64, Ordering};

/// Contextual hint catalog, keybind lookup, and placeholder resolution APIs under test.
use zapret_rs::tui::{DEFAULT_HINTS_TOML, HintCatalog, HintId, Keybinds, resolve_key_placeholders};

/// Generates a unique temporary directory under `$TMPDIR` for test isolation.
fn unique_temp_dir(prefix: &str) -> std::path::PathBuf
{
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("{prefix}_{}_{n}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    dir
}

/// Ensures every [`HintId`] maps 1:1 to a non-empty entry in compiled `config/hints.toml`.
#[test]
fn embedded_hints_cover_all_ids_with_non_empty_copy()
{
    let mut strict = HintCatalog::embedded();
    strict
        .merge_toml_str(DEFAULT_HINTS_TOML)
        .expect("compiled config/hints.toml should parse cleanly");

    for &id in HintId::ALL
    {
        assert_eq!(HintId::from_key(id.key()), Some(id), "key roundtrip failed for {id:?}");
        let entry = strict
            .get(id)
            .unwrap_or_else(|| panic!("missing entry for hint id `{}` in config/hints.toml", id.key()));
        assert!(
            !entry
                .title
                .trim()
                .is_empty(),
            "empty title for hint `{}`",
            id.key()
        );
        assert!(
            !entry
                .body
                .trim()
                .is_empty(),
            "empty body for hint `{}`",
            id.key()
        );
    }
}

/// Ensures every `{key:...}` token in `config/hints.toml` points to a valid `Keybinds` field.
#[test]
fn embedded_hints_reference_only_valid_keybind_placeholders()
{
    let kb = Keybinds::default();
    let catalog = HintCatalog::embedded();

    for &id in HintId::ALL
    {
        let entry = catalog
            .get(id)
            .expect("hint entry present");
        let mut rest = entry
            .body
            .as_str();
        while let Some(start) = rest.find("{key:")
        {
            let tail = &rest[start + 5..];
            let end = tail
                .find('}')
                .unwrap_or_else(|| panic!("unclosed placeholder in hint `{}`", id.key()));
            let key_id = tail[..end].trim();
            assert!(
                kb.lookup(key_id)
                    .is_some(),
                "hint `{}` references unknown keybind `{key_id}`",
                id.key()
            );
            rest = &tail[end + 1..];
        }
    }
}

/// Verifies partial user overrides replace only specified fields while preserving defaults elsewhere.
#[test]
fn user_override_file_overlays_partial_fields_cleanly()
{
    let dir = unique_temp_dir("zapret_hints_ok");
    let path = dir.join("hints.toml");
    fs::write(
        &path,
        "[finder.domains]\nbody = \"Custom test domains copy\"\n\n[settings.theme]\ntitle = \"Palette\"\n",
    )
    .expect("write test hints.toml");

    let (catalog, warning) = HintCatalog::load_with_override(Some(&path));
    assert!(warning.is_none(), "unexpected warning: {warning:?}");

    let domains = catalog
        .get(HintId::FinderDomains)
        .expect("finder.domains present");
    assert_eq!(domains.title, "Target Domains");
    assert_eq!(domains.body, "Custom test domains copy");

    let theme = catalog
        .get(HintId::SettingsTheme)
        .expect("settings.theme present");
    assert_eq!(theme.title, "Palette");
    assert!(
        theme
            .body
            .contains("{key:settings.rebind}")
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Verifies malformed or unknown-key user override files fall back to defaults with a warning.
#[test]
fn invalid_user_override_falls_back_with_warning()
{
    let dir = unique_temp_dir("zapret_hints_bad");
    let path = dir.join("hints.toml");
    fs::write(&path, "[unknown.section]\ntitle = \"Oops\"\n").expect("write invalid hints.toml");

    let (catalog, warning) = HintCatalog::load_with_override(Some(&path));
    assert!(warning.is_some(), "expected warning for unknown hint key");
    let embedded = HintCatalog::embedded();
    assert_eq!(catalog.get(HintId::FinderDomains), embedded.get(HintId::FinderDomains));

    let _ = fs::remove_dir_all(&dir);
}

/// Verifies `{key:section.field}` expands live remapped keys cleanly and borrows unchanged text.
#[test]
fn key_placeholder_interpolation_uses_active_keybinds()
{
    let unchanged = resolve_key_placeholders("Plain descriptive copy", &Keybinds::default());
    assert!(matches!(unchanged, std::borrow::Cow::Borrowed(_)));

    let kb: Keybinds = toml::from_str("[finder]\nsave_toml = \"Ctrl+s\"\n").expect("parse Keybinds");

    let rendered =
        resolve_key_placeholders("Save via {key:finder.save_toml}; keep {key:missing.action}", &kb);
    assert_eq!(rendered.as_ref(), "Save via Ctrl+s; keep {key:missing.action}");
}
