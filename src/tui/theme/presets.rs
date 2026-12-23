//! Built-in `zapret-rs` TUI color theme struct, color parsers, and compiled preset catalog.

/// Ordered lookup of `[<preset>]` palette sections inside `config/themes.toml`.
use std::collections::BTreeMap;
/// One-time lazy initialization cache for parsed built-in palette presets.
use std::sync::OnceLock;

/// `ratatui` 24-bit RGB and standard 16-color terminal palette types.
use ratatui::style::Color;

/// Built-in palette definitions compiled into the binary from `config/themes.toml`.
pub const DEFAULT_THEMES_TOML: &str = include_str!("../../../config/themes.toml");

/// Ordered names of all built-in TUI theme presets selectable in Tab 7 Settings or `--theme`.
pub const PRESET_NAMES: &[&str] = &["neon", "tokyo", "dracula", "gruvbox", "ansi"];

/// Complete 16-slot color palette driving borders, highlights, telemetry badges, and syntax colors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme
{
    /// Active preset identifier or `"custom"` when individual slots were overridden.
    pub name: &'static str,
    /// Primary accent color for gauges, protocol tags, and live focus highlights.
    pub accent: Color,
    /// High-contrast cyan accent for focused borders, TOML keys, and active tab highlights.
    pub accent_bright: Color,
    /// Structural panel border color (bright enough to stay clear on translucent dark terminals).
    pub frame: Color,
    /// Informational accent for titles, outgoing direction badges, and config paths.
    pub info: Color,
    /// Success accent for passing statuses and positive log bodies.
    pub ok: Color,
    /// High-contrast green for active running state, `[x]` checkboxes, and TOML strings.
    pub ok_bright: Color,
    /// Warning accent for paused capture, edits, and modified counters.
    pub warn: Color,
    /// High-contrast yellow/gold for `[key]` keycaps, numbers, RTTs, and focus markers.
    pub warn_bright: Color,
    /// Error accent for invalid TOML borders and error log bodies.
    pub err: Color,
    /// High-contrast red/coral for error badges and root UID warnings.
    pub err_bright: Color,
    /// Special accent for desync counters and strategy tags.
    pub special: Color,
    /// High-contrast magenta/pink for profile badges, TOML/`nftables` keywords, and UDP rows.
    pub special_bright: Color,
    /// Primary bright body text color.
    pub text: Color,
    /// Secondary descriptive label color.
    pub subtle: Color,
    /// Dimmed comment, placeholder, and delimiter color (kept legible over dark backgrounds).
    pub muted: Color,
    /// Background highlight color for active table headers and selected list/table rows.
    pub highlight_bg: Color,
}

/// Canonical ANSI color names mapped cleanly for both parsing and serialization.
const NAMED_COLORS: &[(&str, Color)] = &[
    ("black", Color::Black),
    ("red", Color::Red),
    ("green", Color::Green),
    ("yellow", Color::Yellow),
    ("blue", Color::Blue),
    ("magenta", Color::Magenta),
    ("cyan", Color::Cyan),
    ("gray", Color::Gray),
    ("dark-gray", Color::DarkGray),
    ("light-red", Color::LightRed),
    ("light-green", Color::LightGreen),
    ("light-yellow", Color::LightYellow),
    ("light-blue", Color::LightBlue),
    ("light-magenta", Color::LightMagenta),
    ("light-cyan", Color::LightCyan),
    ("white", Color::White),
];

/// Builds a [`Theme`] cleanly from ordered 16-slot colors for compile-time fallbacks.
const fn theme_from_slots(name: &'static str, s: [Color; 16]) -> Theme
{
    Theme {
        name,
        accent: s[0],
        accent_bright: s[1],
        frame: s[2],
        info: s[3],
        ok: s[4],
        ok_bright: s[5],
        warn: s[6],
        warn_bright: s[7],
        err: s[8],
        err_bright: s[9],
        special: s[10],
        special_bright: s[11],
        text: s[12],
        subtle: s[13],
        muted: s[14],
        highlight_bg: s[15],
    }
}

/// Compile-time 16-color safety fallback used only if embedded `config/themes.toml` fails parsing.
const ANSI_SAFETY_THEME: Theme = theme_from_slots(
    "ansi",
    [
        Color::Cyan,
        Color::LightCyan,
        Color::LightBlue,
        Color::LightBlue,
        Color::Green,
        Color::LightGreen,
        Color::Yellow,
        Color::LightYellow,
        Color::Red,
        Color::LightRed,
        Color::Magenta,
        Color::LightMagenta,
        Color::White,
        Color::Gray,
        Color::Gray,
        Color::DarkGray,
    ],
);

/// Parses `#RRGGBB` / `RRGGBB` hex colors or standard ANSI color names into a [`Color`].
pub fn parse_color(spec: &str) -> Result<Color, String>
{
    let trimmed = spec.trim();
    let hex = trimmed
        .strip_prefix('#')
        .unwrap_or(trimmed);
    if hex.len() == 6
        && hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        let r = u8::from_str_radix(&hex[0..2], 16).map_err(|_| format!("invalid hex color '{spec}'"))?;
        let g = u8::from_str_radix(&hex[2..4], 16).map_err(|_| format!("invalid hex color '{spec}'"))?;
        let b = u8::from_str_radix(&hex[4..6], 16).map_err(|_| format!("invalid hex color '{spec}'"))?;
        return Ok(Color::Rgb(r, g, b));
    }
    let norm = trimmed
        .to_ascii_lowercase()
        .replace('_', "-");
    let canonical = match norm.as_str()
    {
        "grey" => "gray",
        "dark-grey" => "dark-gray",
        other => other,
    };
    NAMED_COLORS
        .iter()
        .find_map(|&(name, col)| (name == canonical).then_some(col))
        .ok_or_else(|| format!("invalid color '{spec}' (use #RRGGBB hex or ANSI color name)"))
}

/// Formats a [`Color`] back into a `#RRGGBB` hex string or canonical ANSI name.
pub fn format_color(color: Color) -> String
{
    if let Color::Rgb(r, g, b) = color
    {
        return format!("#{r:02x}{g:02x}{b:02x}");
    }
    NAMED_COLORS
        .iter()
        .find_map(|&(name, col)| (col == color).then(|| name.to_owned()))
        .unwrap_or_else(|| "#ffffff".to_owned())
}

/// Returns mutable references paired with their canonical key names inside `theme`.
fn slot_muts(theme: &mut Theme) -> [(&'static str, &mut Color); 16]
{
    [
        ("accent", &mut theme.accent),
        ("accent_bright", &mut theme.accent_bright),
        ("frame", &mut theme.frame),
        ("info", &mut theme.info),
        ("ok", &mut theme.ok),
        ("ok_bright", &mut theme.ok_bright),
        ("warn", &mut theme.warn),
        ("warn_bright", &mut theme.warn_bright),
        ("err", &mut theme.err),
        ("err_bright", &mut theme.err_bright),
        ("special", &mut theme.special),
        ("special_bright", &mut theme.special_bright),
        ("text", &mut theme.text),
        ("subtle", &mut theme.subtle),
        ("muted", &mut theme.muted),
        ("highlight_bg", &mut theme.highlight_bg),
    ]
}

/// Parses one complete 16-slot `[<name>]` palette entry strictly from `slots`.
fn parse_full_preset(name: &'static str, slots: &BTreeMap<String, String>) -> Result<Theme, String>
{
    let mut theme = Theme { name, ..ANSI_SAFETY_THEME };
    let mut matched = 0usize;
    for (slot_key, target) in slot_muts(&mut theme)
    {
        let raw = slots
            .get(slot_key)
            .ok_or_else(|| format!("preset '{name}' missing slot '{slot_key}'"))?;
        *target = parse_color(raw)?;
        matched += 1;
    }
    if slots.len() != matched
    {
        return Err(format!("preset '{name}' contains unrecognized keys"));
    }
    Ok(theme)
}

/// Parses the five built-in palettes from `toml_str` in `PRESET_NAMES` order.
pub fn parse_preset_catalog(toml_str: &str) -> Result<[Theme; 5], String>
{
    let raw: BTreeMap<String, BTreeMap<String, String>> =
        toml::from_str(toml_str).map_err(|err| format!("invalid themes.toml: {err}"))?;
    if raw.len() != PRESET_NAMES.len()
    {
        return Err(format!(
            "themes.toml must define exactly {} presets, found {}",
            PRESET_NAMES.len(),
            raw.len()
        ));
    }
    let mut catalog = [ANSI_SAFETY_THEME; 5];
    for (idx, &name) in PRESET_NAMES
        .iter()
        .enumerate()
    {
        let slots = raw
            .get(name)
            .ok_or_else(|| format!("themes.toml missing preset '[{name}]'"))?;
        catalog[idx] = parse_full_preset(name, slots)?;
    }
    Ok(catalog)
}

/// Returns the lazily parsed built-in palette catalog backed by `config/themes.toml`.
fn preset_catalog() -> &'static [Theme; 5]
{
    static PRESETS: OnceLock<[Theme; 5]> = OnceLock::new();
    PRESETS.get_or_init(|| {
        parse_preset_catalog(DEFAULT_THEMES_TOML).unwrap_or([
            Theme { name: "neon", ..ANSI_SAFETY_THEME },
            Theme { name: "tokyo", ..ANSI_SAFETY_THEME },
            Theme { name: "dracula", ..ANSI_SAFETY_THEME },
            Theme { name: "gruvbox", ..ANSI_SAFETY_THEME },
            ANSI_SAFETY_THEME,
        ])
    })
}

impl Default for Theme
{
    /// Returns the vivid high-contrast `"neon"` preset by default.
    fn default() -> Self
    {
        Self::neon()
    }
}

impl Theme
{
    /// Vivid high-contrast default preset loaded from `[neon]` in `config/themes.toml`.
    pub fn neon() -> Self
    {
        preset_catalog()[0]
    }

    /// Tokyo Night inspired palette loaded from `[tokyo]` in `config/themes.toml`.
    pub fn tokyo() -> Self
    {
        preset_catalog()[1]
    }

    /// Dracula palette loaded from `[dracula]` in `config/themes.toml`.
    pub fn dracula() -> Self
    {
        preset_catalog()[2]
    }

    /// Warm Gruvbox Bright palette loaded from `[gruvbox]` in `config/themes.toml`.
    pub fn gruvbox() -> Self
    {
        preset_catalog()[3]
    }

    /// Classic 16-color bright ANSI palette loaded from `[ansi]` in `config/themes.toml`.
    pub fn ansi() -> Self
    {
        preset_catalog()[4]
    }

    /// Looks up a built-in preset by case-insensitive name or alias.
    pub fn from_preset(name: &str) -> Option<Self>
    {
        let catalog = preset_catalog();
        match name
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "neon" => Some(catalog[0]),
            "tokyo" | "tokyonight" | "tokyo-night" => Some(catalog[1]),
            "dracula" => Some(catalog[2]),
            "gruvbox" => Some(catalog[3]),
            "ansi" => Some(catalog[4]),
            _ => None,
        }
    }

    /// Cycles cleanly to the next built-in preset after `self.name`.
    pub fn next_preset(self) -> Self
    {
        let idx = PRESET_NAMES
            .iter()
            .position(|&n| n == self.name)
            .unwrap_or(PRESET_NAMES.len() - 1);
        let next = PRESET_NAMES[(idx + 1) % PRESET_NAMES.len()];
        Self::from_preset(next).unwrap_or_else(Self::neon)
    }
}
