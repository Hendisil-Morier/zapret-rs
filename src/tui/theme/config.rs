//! Configurable `zapret-rs` TUI color themes: TOML override parsing and `--theme` resolution.

/// Deserialization for user theme override TOML files (`theme.toml` fragments and `[theme]`).
use serde::Deserialize;

/// `~/` path expansion helper for explicit `--theme <path>` files.
use crate::tools::expand_tilde;

/// Re-exported palette struct, color parser/formatter, and preset catalog helpers.
pub use crate::tui::theme::presets::{
    DEFAULT_THEMES_TOML, PRESET_NAMES, Theme, format_color, parse_color, parse_preset_catalog,
};

/// Declares `THEME_FILE_KEYS`, [`RawThemeFile`], `Theme::apply_raw_overrides`, and `Theme::color_entries`
/// from one single ordered list of palette fields.
macro_rules! define_theme_schema {
    (
        $(
            $(#[$doc:meta])*
            $field:ident
        ),+ $(,)?
    ) => {
        /// Theme palette field names recognized when importing a standalone `theme.toml` fragment.
        pub(crate) const THEME_FILE_KEYS: &[&str] = &[
            "preset",
            $( stringify!($field), )+
        ];

        /// Raw TOML schema accepted from imported `theme.toml` fragments, `[theme]` in `config.toml`, or `--theme`.
        #[derive(Debug, Clone, Default, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub(crate) struct RawThemeFile
        {
            /// Optional base preset name (`neon`, `tokyo`, `dracula`, `gruvbox`, `ansi`).
            preset: Option<String>,
            $(
                $(#[$doc])*
                $field: Option<String>,
            )+
        }

        impl Theme
        {
            /// Returns all customizable `(toml_key, color)` pairs in canonical display order.
            pub(crate) fn color_entries(self) -> [(&'static str, ratatui::style::Color); 16]
            {
                [
                    $( (stringify!($field), self.$field), )+
                ]
            }

            /// Applies every present color override from `raw`, returning `true` when any override took effect.
            fn apply_raw_overrides(&mut self, raw: &RawThemeFile) -> Result<bool, String>
            {
                let mut overridden = false;
                $(
                    if let Some(spec) = raw.$field.as_deref()
                    {
                        self.$field = parse_color(spec)?;
                        overridden = true;
                    }
                )+
                Ok(overridden)
            }
        }
    };
}

define_theme_schema! {
    /// Override for primary accent.
    accent,
    /// Override for bright accent.
    accent_bright,
    /// Override for panel border color.
    frame,
    /// Override for informational label color.
    info,
    /// Override for success accent.
    ok,
    /// Override for bright success accent.
    ok_bright,
    /// Override for warning accent.
    warn,
    /// Override for bright warning/keycap accent.
    warn_bright,
    /// Override for error accent.
    err,
    /// Override for bright error accent.
    err_bright,
    /// Override for special/desync accent.
    special,
    /// Override for bright magenta/profile accent.
    special_bright,
    /// Override for primary body text.
    text,
    /// Override for secondary labels.
    subtle,
    /// Override for dimmed text and comments.
    muted,
    /// Override for active header/row highlight background.
    highlight_bg,
}

impl Theme
{
    /// Parses a TOML theme configuration string, starting from `preset` (or `neon`) and applying overrides.
    pub fn from_toml_str(input: &str) -> Result<Self, String>
    {
        let raw: RawThemeFile = toml::from_str(input).map_err(|err| format!("invalid theme.toml: {err}"))?;
        Self::from_raw(&raw)
    }

    /// Applies a parsed [`RawThemeFile`] onto its declared `preset` (or `neon` when omitted).
    pub(crate) fn from_raw(raw: &RawThemeFile) -> Result<Self, String>
    {
        let mut theme = match raw
            .preset
            .as_deref()
        {
            Some(name) => Self::from_preset(name).ok_or_else(|| {
                format!("unknown theme preset '{name}' (expected one of: {})", PRESET_NAMES.join(", "))
            })?,
            None => Self::neon(),
        };
        if theme.apply_raw_overrides(raw)?
        {
            theme.name = "custom";
        }
        Ok(theme)
    }
}

/// Resolves a CLI `--theme <preset|path>` override into a [`Theme`].
///
/// Returns `(theme, optional_warning)` without aborting startup on malformed custom files.
pub fn resolve_theme(cli_spec: &str) -> (Theme, Option<String>)
{
    let spec = cli_spec.trim();
    if spec.is_empty()
    {
        return (Theme::neon(), None);
    }
    if let Some(preset) = Theme::from_preset(spec)
    {
        return (preset, None);
    }
    let path = expand_tilde(spec);
    match std::fs::read_to_string(&path)
    {
        Ok(text) => match Theme::from_toml_str(&text)
        {
            Ok(t) => (t, None),
            Err(err) => (Theme::neon(), Some(format!("Theme {} error: {err}", path.display()))),
        },
        Err(err) =>
        {
            (Theme::neon(), Some(format!("Unknown theme or unreadable file {}: {err}", path.display())))
        }
    }
}
