//! Declarative Tab 1 (`Strategy Finder`) field descriptors unifying labels, styling, hints, and edits.

/// Copy-on-write strings supporting static labels and formatted `NetworkScope` previews.
use std::borrow::Cow;

/// `ratatui` foreground palette slot type read from the active theme.
use ratatui::style::Color;

/// Strategy scan thoroughness enum cycled on the `Scan Level` row.
use crate::tools::ScanLevel;
/// Formatted live active-network preview helper for the `Network Scope` row.
use crate::tui::finder::net::format_finder_network_scope_label;
/// Contextual hint topic identifiers bound 1:1 with each Strategy Finder field.
use crate::tui::hints::HintId;
/// Tab 1 form state holding input text buffers and persistent [`FinderPrefs`].
use crate::tui::tab_states::FinderState;
/// Configurable TUI theme palette queried for row labels and field values.
use crate::tui::theme::config::Theme;
/// Interactive Strategy Finder form field enum aligned 1:1 with [`FINDER_FIELD_SPECS`].
use crate::tui::types::FinderField;

/// Function pointer resolving one theme color slot from [`Theme`].
pub type ThemeColor = fn(&Theme) -> Color;

/// Interactive control classification for one Strategy Finder setup row.
#[derive(Debug, Clone, Copy)]
pub enum FinderFieldKind
{
    /// Editable single-line text buffer entered on `Enter` / click when focused.
    Text
    {
        /// Reads the current text buffer slice.
        get: fn(&FinderState) -> &str,
        /// Borrows the mutable underlying string buffer for editing.
        get_mut: fn(&mut FinderState) -> &mut String,
        /// Muted placeholder shown when empty and unfocused.
        placeholder: Option<&'static str>,
        /// Foreground color function applied to non-focused rendered text.
        value_color: ThemeColor,
    },
    /// Binary `[x]` / `[ ]` checkbox toggled directly on `Space` / `Enter` / click.
    Bool
    {
        /// Reads the active boolean state.
        get: fn(&FinderState) -> bool,
        /// Borrows the mutable boolean field for toggling.
        get_mut: fn(&mut FinderState) -> &mut bool,
    },
    /// Enumerated selector cycled forward on `Space` / `Enter` / click.
    Cycle
    {
        /// Formats the currently selected option label.
        display: fn(&FinderState) -> Cow<'static, str>,
        /// Advances the selector to the next valid variant.
        cycle: fn(&mut FinderState),
        /// Foreground color function applied to the unfocused rendered option.
        value_color: ThemeColor,
    },
}

/// Complete declarative UI, input, and contextual-hint specification for one Tab 1 setup row.
#[derive(Debug, Clone, Copy)]
pub struct FinderFieldSpec
{
    /// Enum variant represented by this table entry.
    pub field: FinderField,
    /// Fixed-width left column label rendered in the Setup list.
    pub label: &'static str,
    /// Foreground color function used for the unfocused row label.
    pub label_color: ThemeColor,
    /// Contextual `[hints]` topic paired with this row.
    pub hint: HintId,
    /// Control kind, accessors, and mutation callbacks.
    pub kind: FinderFieldKind,
}

/// Returns the accent bright palette color slot.
fn col_accent_bright(t: &Theme) -> Color
{
    t.accent_bright
}

/// Returns the info palette color slot.
fn col_info(t: &Theme) -> Color
{
    t.info
}

/// Returns the warning palette color slot.
fn col_warn(t: &Theme) -> Color
{
    t.warn
}

/// Returns the bright warning palette color slot.
fn col_warn_bright(t: &Theme) -> Color
{
    t.warn_bright
}

/// Returns the bright special palette color slot.
fn col_special_bright(t: &Theme) -> Color
{
    t.special_bright
}

/// Returns the bright ok palette color slot.
fn col_ok_bright(t: &Theme) -> Color
{
    t.ok_bright
}

/// Advances `prefs.level` cyclically (`Quick` -> `Standard` -> `Force` -> `Quick`).
fn cycle_scan_level(f: &mut FinderState)
{
    f.prefs.level = match f.prefs.level
    {
        ScanLevel::Quick => ScanLevel::Standard,
        ScanLevel::Standard => ScanLevel::Force,
        ScanLevel::Force => ScanLevel::Quick,
    };
}

/// Formats `prefs.ip_mode` for display in Tab 1 Setup.
fn display_ip_mode(f: &FinderState) -> Cow<'static, str>
{
    Cow::Borrowed(
        f.prefs
            .ip_mode
            .label(),
    )
}

/// Advances `prefs.ip_mode` to the next variant.
fn cycle_ip_mode(f: &mut FinderState)
{
    f.prefs.ip_mode = f
        .prefs
        .ip_mode
        .next();
}

/// Formats `prefs.domain_scope` for display in Tab 1 Setup.
fn display_domain_scope(f: &FinderState) -> Cow<'static, str>
{
    Cow::Borrowed(
        f.prefs
            .domain_scope
            .label(),
    )
}

/// Advances `prefs.domain_scope` to the next variant.
fn cycle_domain_scope(f: &mut FinderState)
{
    f.prefs
        .domain_scope = f
        .prefs
        .domain_scope
        .next();
}

/// Builds a text-input [`FinderFieldSpec`] (`colors = (label_color, value_color)`).
const fn text_spec(
    field: FinderField,
    label: &'static str,
    colors: (ThemeColor, ThemeColor),
    hint: HintId,
    get: fn(&FinderState) -> &str,
    get_mut: fn(&mut FinderState) -> &mut String,
    placeholder: Option<&'static str>,
) -> FinderFieldSpec
{
    FinderFieldSpec {
        field,
        label,
        label_color: colors.0,
        hint,
        kind: FinderFieldKind::Text { get, get_mut, placeholder, value_color: colors.1 },
    }
}

/// Builds a boolean checkbox [`FinderFieldSpec`].
const fn bool_spec(
    field: FinderField,
    label: &'static str,
    label_color: ThemeColor,
    hint: HintId,
    get: fn(&FinderState) -> bool,
    get_mut: fn(&mut FinderState) -> &mut bool,
) -> FinderFieldSpec
{
    FinderFieldSpec { field, label, label_color, hint, kind: FinderFieldKind::Bool { get, get_mut } }
}

/// Builds a cyclic option selector [`FinderFieldSpec`].
const fn cycle_spec(
    field: FinderField,
    label: &'static str,
    label_color: ThemeColor,
    hint: HintId,
    display: fn(&FinderState) -> Cow<'static, str>,
    cycle: fn(&mut FinderState),
    value_color: ThemeColor,
) -> FinderFieldSpec
{
    FinderFieldSpec {
        field,
        label,
        label_color,
        hint,
        kind: FinderFieldKind::Cycle { display, cycle, value_color },
    }
}

/// Ordered Tab 1 Strategy Finder row descriptors matching [`FinderField::ALL`] 1:1.
pub const FINDER_FIELD_SPECS: &[FinderFieldSpec] = &[
    text_spec(
        FinderField::Domains,
        "Domains      ",
        (col_accent_bright, col_accent_bright),
        HintId::FinderDomains,
        |f| &f.domains_input,
        |f| &mut f.domains_input,
        Some("<press Enter to type domain(s)>"),
    ),
    bool_spec(
        FinderField::ProtoHttp,
        "HTTP (80)    ",
        col_info,
        HintId::FinderProtoHttp,
        |f| {
            f.prefs
                .proto_http
        },
        |f| {
            &mut f
                .prefs
                .proto_http
        },
    ),
    bool_spec(
        FinderField::ProtoTls12,
        "TLS 1.2 (443)",
        col_info,
        HintId::FinderProtoTls12,
        |f| {
            f.prefs
                .proto_tls12
        },
        |f| {
            &mut f
                .prefs
                .proto_tls12
        },
    ),
    bool_spec(
        FinderField::ProtoTls13,
        "TLS 1.3 (443)",
        col_info,
        HintId::FinderProtoTls13,
        |f| {
            f.prefs
                .proto_tls13
        },
        |f| {
            &mut f
                .prefs
                .proto_tls13
        },
    ),
    bool_spec(
        FinderField::ProtoHttp3,
        "HTTP/3 (UDP) ",
        col_info,
        HintId::FinderProtoHttp3,
        |f| {
            f.prefs
                .proto_http3
        },
        |f| {
            &mut f
                .prefs
                .proto_http3
        },
    ),
    cycle_spec(
        FinderField::IpMode,
        "IP Version   ",
        col_special_bright,
        HintId::FinderIpMode,
        display_ip_mode,
        cycle_ip_mode,
        col_warn_bright,
    ),
    cycle_spec(
        FinderField::Level,
        "Scan Level   ",
        col_special_bright,
        HintId::FinderLevel,
        |f| {
            Cow::Borrowed(
                f.prefs
                    .level
                    .as_str(),
            )
        },
        cycle_scan_level,
        col_special_bright,
    ),
    bool_spec(
        FinderField::StopOnFirst,
        "Stop On First",
        col_warn,
        HintId::FinderStopOnFirst,
        |f| {
            f.prefs
                .stop_on_first
        },
        |f| {
            &mut f
                .prefs
                .stop_on_first
        },
    ),
    bool_spec(
        FinderField::NoNft,
        if cfg!(windows) { "Manual Filter" } else { "Manual nft   " },
        col_warn,
        HintId::FinderNoNft,
        |f| f.no_nft,
        |f| &mut f.no_nft,
    ),
    text_spec(
        FinderField::LuaDir,
        "Lua Dir      ",
        (col_ok_bright, col_info),
        HintId::FinderLuaDir,
        |f| &f.lua_dir_input,
        |f| &mut f.lua_dir_input,
        None,
    ),
    text_spec(
        FinderField::OutputPath,
        "Config Path  ",
        (col_ok_bright, col_info),
        HintId::FinderOutputPath,
        |f| &f.output_path,
        |f| &mut f.output_path,
        None,
    ),
    cycle_spec(
        FinderField::DomainScope,
        "Domain Scope ",
        col_special_bright,
        HintId::FinderDomainScope,
        display_domain_scope,
        cycle_domain_scope,
        col_warn_bright,
    ),
    bool_spec(
        FinderField::Circular,
        "Failover     ",
        col_warn,
        HintId::FinderCircular,
        |f| {
            f.prefs
                .circular
        },
        |f| {
            &mut f
                .prefs
                .circular
        },
    ),
    cycle_spec(
        FinderField::NetworkScope,
        "Network Scope",
        col_special_bright,
        HintId::FinderNetworkScope,
        |f| {
            Cow::Owned(format_finder_network_scope_label(
                f.prefs
                    .network_scope,
            ))
        },
        |f| {
            f.prefs
                .network_scope = f
                .prefs
                .network_scope
                .next()
        },
        col_warn_bright,
    ),
];

/// Returns the [`FinderFieldSpec`] matching `field` (`FinderField::ALL` preserves exact declaration order).
pub const fn finder_field_spec(field: FinderField) -> &'static FinderFieldSpec
{
    &FINDER_FIELD_SPECS[field as usize]
}
