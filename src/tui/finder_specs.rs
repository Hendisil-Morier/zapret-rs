//! Declarative Tab 1 (`Strategy Finder`) field descriptors unifying labels, styling, hints, and edits.

/// Copy-on-write strings supporting static labels and formatted `NetworkScope` previews.
use std::borrow::Cow;

/// `ratatui` foreground palette slot type read from the active theme.
use ratatui::style::Color;

/// Strategy scan thoroughness enum cycled on the `Scan Level` row.
use crate::tools::ScanLevel;
/// Formatted live active-network preview helper for the `Network Scope` row.
use crate::tui::finder_net::format_finder_network_scope_label;
/// Contextual hint topic identifiers bound 1:1 with each Strategy Finder field.
use crate::tui::hints::HintId;
/// Tab 1 form state holding input text buffers and persistent [`FinderPrefs`].
use crate::tui::tab_states::FinderState;
/// Configurable TUI theme palette queried for row labels and field values.
use crate::tui::theme_config::Theme;
/// Interactive Strategy Finder form field enum aligned 1:1 with [`FINDER_FIELD_SPECS`].
use crate::tui::types::FinderField;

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
        value_color: fn(&Theme) -> Color,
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
        value_color: fn(&Theme) -> Color,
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
    pub label_color: fn(&Theme) -> Color,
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

/// Ordered Tab 1 Strategy Finder row descriptors matching [`FinderField::ALL`] 1:1.
pub const FINDER_FIELD_SPECS: &[FinderFieldSpec] = &[
    FinderFieldSpec {
        field: FinderField::Domains,
        label: "Domains      ",
        label_color: col_accent_bright,
        hint: HintId::FinderDomains,
        kind: FinderFieldKind::Text {
            get: |f| &f.domains_input,
            get_mut: |f| &mut f.domains_input,
            placeholder: Some("<press Enter to type domain(s)>"),
            value_color: col_accent_bright,
        },
    },
    FinderFieldSpec {
        field: FinderField::ProtoHttp,
        label: "HTTP (80)    ",
        label_color: col_info,
        hint: HintId::FinderProtoHttp,
        kind: FinderFieldKind::Bool {
            get: |f| {
                f.prefs
                    .proto_http
            },
            get_mut: |f| {
                &mut f
                    .prefs
                    .proto_http
            },
        },
    },
    FinderFieldSpec {
        field: FinderField::ProtoTls12,
        label: "TLS 1.2 (443)",
        label_color: col_info,
        hint: HintId::FinderProtoTls12,
        kind: FinderFieldKind::Bool {
            get: |f| {
                f.prefs
                    .proto_tls12
            },
            get_mut: |f| {
                &mut f
                    .prefs
                    .proto_tls12
            },
        },
    },
    FinderFieldSpec {
        field: FinderField::ProtoTls13,
        label: "TLS 1.3 (443)",
        label_color: col_info,
        hint: HintId::FinderProtoTls13,
        kind: FinderFieldKind::Bool {
            get: |f| {
                f.prefs
                    .proto_tls13
            },
            get_mut: |f| {
                &mut f
                    .prefs
                    .proto_tls13
            },
        },
    },
    FinderFieldSpec {
        field: FinderField::ProtoHttp3,
        label: "HTTP/3 (UDP) ",
        label_color: col_info,
        hint: HintId::FinderProtoHttp3,
        kind: FinderFieldKind::Bool {
            get: |f| {
                f.prefs
                    .proto_http3
            },
            get_mut: |f| {
                &mut f
                    .prefs
                    .proto_http3
            },
        },
    },
    FinderFieldSpec {
        field: FinderField::IpMode,
        label: "IP Version   ",
        label_color: col_special_bright,
        hint: HintId::FinderIpMode,
        kind: FinderFieldKind::Cycle {
            display: |f| {
                Cow::Borrowed(
                    f.prefs
                        .ip_mode
                        .label(),
                )
            },
            cycle: |f| {
                f.prefs.ip_mode = f
                    .prefs
                    .ip_mode
                    .next()
            },
            value_color: col_warn_bright,
        },
    },
    FinderFieldSpec {
        field: FinderField::Level,
        label: "Scan Level   ",
        label_color: col_special_bright,
        hint: HintId::FinderLevel,
        kind: FinderFieldKind::Cycle {
            display: |f| {
                Cow::Borrowed(
                    f.prefs
                        .level
                        .as_str(),
                )
            },
            cycle: cycle_scan_level,
            value_color: col_special_bright,
        },
    },
    FinderFieldSpec {
        field: FinderField::StopOnFirst,
        label: "Stop On First",
        label_color: col_warn,
        hint: HintId::FinderStopOnFirst,
        kind: FinderFieldKind::Bool {
            get: |f| {
                f.prefs
                    .stop_on_first
            },
            get_mut: |f| {
                &mut f
                    .prefs
                    .stop_on_first
            },
        },
    },
    FinderFieldSpec {
        field: FinderField::NoNft,
        label: if cfg!(windows) { "Manual Filter" } else { "Manual nft   " },
        label_color: col_warn,
        hint: HintId::FinderNoNft,
        kind: FinderFieldKind::Bool { get: |f| f.no_nft, get_mut: |f| &mut f.no_nft },
    },
    FinderFieldSpec {
        field: FinderField::LuaDir,
        label: "Lua Dir      ",
        label_color: col_ok_bright,
        hint: HintId::FinderLuaDir,
        kind: FinderFieldKind::Text {
            get: |f| &f.lua_dir_input,
            get_mut: |f| &mut f.lua_dir_input,
            placeholder: None,
            value_color: col_info,
        },
    },
    FinderFieldSpec {
        field: FinderField::OutputPath,
        label: "Config Path  ",
        label_color: col_ok_bright,
        hint: HintId::FinderOutputPath,
        kind: FinderFieldKind::Text {
            get: |f| &f.output_path,
            get_mut: |f| &mut f.output_path,
            placeholder: None,
            value_color: col_info,
        },
    },
    FinderFieldSpec {
        field: FinderField::DomainScope,
        label: "Domain Scope ",
        label_color: col_special_bright,
        hint: HintId::FinderDomainScope,
        kind: FinderFieldKind::Cycle {
            display: |f| {
                Cow::Borrowed(
                    f.prefs
                        .domain_scope
                        .label(),
                )
            },
            cycle: |f| {
                f.prefs
                    .domain_scope = f
                    .prefs
                    .domain_scope
                    .next()
            },
            value_color: col_warn_bright,
        },
    },
    FinderFieldSpec {
        field: FinderField::Circular,
        label: "Failover     ",
        label_color: col_warn,
        hint: HintId::FinderCircular,
        kind: FinderFieldKind::Bool {
            get: |f| {
                f.prefs
                    .circular
            },
            get_mut: |f| {
                &mut f
                    .prefs
                    .circular
            },
        },
    },
    FinderFieldSpec {
        field: FinderField::NetworkScope,
        label: "Network Scope",
        label_color: col_special_bright,
        hint: HintId::FinderNetworkScope,
        kind: FinderFieldKind::Cycle {
            display: |f| {
                Cow::Owned(format_finder_network_scope_label(
                    f.prefs
                        .network_scope,
                ))
            },
            cycle: |f| {
                f.prefs
                    .network_scope = f
                    .prefs
                    .network_scope
                    .next()
            },
            value_color: col_warn_bright,
        },
    },
];

/// Returns the [`FinderFieldSpec`] matching `field` (`FinderField::ALL` preserves exact declaration order).
pub const fn finder_field_spec(field: FinderField) -> &'static FinderFieldSpec
{
    &FINDER_FIELD_SPECS[field as usize]
}
