//! Data types, navigation enums, and worker events for the `zapret-rs` TUI.

/// Serialization support for preserving navigation state across seamless `setcap` restarts.
use serde::{Deserialize, Serialize};

/// Strategy catalog enums and completed scan reports forwarded into UI events.
use crate::tools::{IpFamily, ProbeProtocol, ScanReport};

/// Top-level navigation tabs and shared scroll helpers, re-exported for existing paths.
pub use crate::tui::tabs::{ActiveTab, adjust_log_scroll_key, adjust_pane_scroll_key};
/// Shared inline text buffer outcome, editor, list windowing, and cursor stepping helpers.
pub(crate) use crate::tui::tabs::{
    TextInputOutcome, apply_cursor_edit_key, format_inline_cursor_value, handle_inline_text_key_with_cursor,
    pane_max_scroll, step_selection, step_u16_scroll, visible_window, wrapped_visual_lines,
};

/// Interactive form rows on the Strategy Finder tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinderField
{
    /// Comma- or space-separated target domains.
    Domains,
    /// Plaintext HTTP (TCP 80) toggle.
    ProtoHttp,
    /// HTTPS TLS 1.2 (TCP 443) toggle.
    ProtoTls12,
    /// HTTPS TLS 1.3 (TCP 443) toggle.
    ProtoTls13,
    /// HTTP/3 QUIC (UDP 443) toggle.
    ProtoHttp3,
    /// IP version selector (`4`, `6`, `46`).
    IpMode,
    /// Scan thoroughness selector (`quick`, `standard`, `force`).
    Level,
    /// Stop on first working strategy per domain toggle.
    StopOnFirst,
    /// Skip automatic `nftables` rule installation toggle.
    NoNft,
    /// Lua scripts directory text field (`zapret-lib.lua`, `zapret-antidpi.lua`).
    LuaDir,
    /// Output `nfqws2.toml` path text field.
    OutputPath,
    /// Domain matching scope for generated profiles (`Scanned Only`, `All Domains`, `Auto Hostlist`).
    DomainScope,
    /// Multi-strategy `circular` failover bundling inside generated `[[profiles]]`.
    Circular,
    /// Network scope tag (`Global`, `Current Wi-Fi SSID`, `Current Interface`, `Current Gateway MAC`).
    NetworkScope,
}

impl FinderField
{
    /// Ordered list of all form rows rendered on the Strategy Finder tab.
    pub const ALL: &'static [Self] = {
        /// Unqualified field variants ordered top-to-bottom for Tab 1 rendering and focus traversal.
        use FinderField::*;
        &[
            Domains,
            ProtoHttp,
            ProtoTls12,
            ProtoTls13,
            ProtoHttp3,
            IpMode,
            Level,
            StopOnFirst,
            NoNft,
            LuaDir,
            OutputPath,
            DomainScope,
            Circular,
            NetworkScope,
        ]
    };

    /// Returns `true` when this row accepts free-form text input.
    pub const fn is_text(self) -> bool
    {
        matches!(self, Self::Domains | Self::LuaDir | Self::OutputPath)
    }
}

/// IP address family mode selectable in the Finder form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpMode
{
    /// IPv4 only.
    V4,
    /// IPv6 only.
    V6,
    /// Both IPv4 and IPv6.
    Both,
}

impl IpMode
{
    /// Cycles through `V4 -> V6 -> Both -> V4`.
    pub const fn next(self) -> Self
    {
        match self
        {
            Self::V4 => Self::V6,
            Self::V6 => Self::Both,
            Self::Both => Self::V4,
        }
    }

    /// Returns a compact display label for the form row.
    pub const fn label(self) -> &'static str
    {
        match self
        {
            Self::V4 => "IPv4 (4)",
            Self::V6 => "IPv6 (6)",
            Self::Both => "IPv4 + IPv6 (46)",
        }
    }

    /// Expands this mode into concrete [`IpFamily`] targets.
    pub fn families(self) -> Vec<IpFamily>
    {
        match self
        {
            Self::V4 => vec![IpFamily::V4],
            Self::V6 => vec![IpFamily::V6],
            Self::Both => vec![IpFamily::V4, IpFamily::V6],
        }
    }
}

/// Lifecycle state of the background strategy scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinderStatus
{
    /// Ready to configure and launch a scan.
    Idle,
    /// Scan is currently executing in the background thread.
    Scanning,
    /// Scan completed (possibly interrupted with partial results).
    Done,
    /// Scan failed to start or encountered a fatal error.
    Error(String),
}

/// Lifecycle state of the live `nfqws2` desync engine or remote attach session on Tab 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunStatus
{
    /// Engine is stopped and not attached to a daemon socket.
    Stopped,
    /// In-process engine is intercepting and desyncing packets.
    Running,
    /// Attached to an external `nfqws2` daemon over its local Unix control socket.
    Attached,
    /// Engine failed to start, attach, or stopped with an error.
    Error(String),
}

/// Progress messages streamed from the background scan thread to the TUI event loop.
#[derive(Debug, Clone)]
pub enum ScanUiEvent
{
    /// Baseline connectivity probe completed for one target.
    Baseline
    {
        /// Target domain.
        domain: String,
        /// Target protocol.
        proto: ProbeProtocol,
        /// Target IP family.
        ipv: IpFamily,
        /// Formatted outcome summary.
        summary: String,
        /// `true` if direct access worked and sweep will be skipped.
        skipped: bool,
    },
    /// One strategy candidate finished probing.
    Candidate
    {
        /// Target domain.
        domain: String,
        /// 1-based candidate index.
        index: usize,
        /// Total candidates in this target's catalog.
        total: usize,
        /// Candidate strategy ID.
        strategy_id: String,
        /// `true` when the strategy passed.
        passed: bool,
        /// Formatted probe summary.
        summary: String,
    },
    /// Non-fatal informational or warning line (e.g., HTTP/3 skipped).
    Notice(String),
    /// Scan completed with full/partial report and rendered `nfqws2.toml`.
    Completed
    {
        /// Completed scan report.
        report: ScanReport,
        /// Rendered `nfqws2.toml` for `report.cover` (empty if no matches).
        rendered_toml: String,
    },
    /// Scan aborted with an error message.
    Failed(String),
}

/// Side-effectful actions requested by [`crate::tui::AppState::handle_key`] and executed by the runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppAction
{
    /// Pure UI state change; no external side effect required.
    None,
    /// Exit the TUI cleanly, tearing down workers and temporary `nftables` rules.
    Quit,
    /// Start a live strategy scan using the current Finder form settings.
    StartScan,
    /// Cancel an active strategy scan.
    StopScan,
    /// Write `active_toml` to `output_path` via `O_NOFOLLOW`.
    SaveConfig,
    /// Start the live in-process `nfqws2` engine or attach to an existing daemon socket.
    StartDaemon,
    /// Stop the live in-process `nfqws2` engine.
    StopDaemon,
    /// Detach cleanly from an attached remote daemon while leaving it running.
    DetachDaemon,
    /// Request list reload (`hostlist`/`ipset`) on an attached remote daemon.
    ReloadRemoteLists,
    /// Request remote daemon shutdown over the control socket after user confirmation.
    StopRemoteDaemon,
    /// Stop the running daemon, wait for it to exit, then start it again (`R` on Tab 2).
    RestartDaemon,
    /// Reload `output_path` from disk into `active_toml`.
    ReloadConfig,
    /// Open `output_path` in `$VISUAL`/`$EDITOR` (seeding a starter file if missing), then reload.
    EditConfig,
    /// Push validated `active_toml` from Tab 3 to an attached remote daemon (`reload_config`).
    PushConfigToDaemon,
    /// Execute the active floating [`crate::tui::AuthModal`] action (`Enter` pressed).
    SubmitModal,
    /// Execute the active floating [`crate::tui::PromptModal`] domain/web action (`Enter` pressed).
    SubmitPrompt,
    /// Stop the in-TUI background Web UI HTTP server when currently running.
    StopWebUi,
    /// Copy the active Web UI pairing passcode (or URL) to the clipboard / OSC 52.
    CopyWebPasscode,
    /// Copy the currently selected or focused TUI item/pane to the OS clipboard / OSC 52.
    CopyContextText,
    /// Paste plain text from the OS clipboard (`Ctrl+v`) into the focused text input.
    PasteClipboard,
    /// Open the active Web UI URL in the default browser and copy its pairing passcode.
    OpenWebUi,
    /// Run the confirmed before/after speed comparison on Tab 4.
    RunSpeedTest,
    /// Cancel an in-flight before/after speed comparison on Tab 4 (`x` or `Esc`).
    CancelSpeedTest,
    /// Delete the currently selected domain in Tab 6 (`Auto Hostlist` or `Blacklist`).
    DeleteSelectedDomain,
    /// Move the selected domain/IP between Auto Hostlist and Blacklist on Tab 6.
    MoveHostlistEntry,
    /// Re-read Auto Hostlist / Blacklist entries and reload any attached daemon.
    ReloadLists,
    /// Toggle persistent `autohostlist_debug` logging in `config.toml` from Tab 6 (`t`).
    ToggleAutohostlistDebug,
    /// Write sparse theme, keybind, and startup path changes to centralized `config.toml` from Tab 7.
    SaveAppConfig,
    /// Persist sparse `[hints]` dismissals or mode updates to centralized `config.toml`.
    SaveHintsPrefs,
    /// Reload centralized `config.toml` from disk in Tab 7 (`l`).
    ReloadAppConfig,
    /// Suspend the TUI to open centralized `config.toml` in `$VISUAL` / `$EDITOR` from Tab 7 (`e`).
    EditAppConfig,
}

/// Action deferred until after a seamless `setcap` capability-grant restart finishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PostCapsAction
{
    /// Automatically resume launching the Strategy Finder scan on Tab 1.
    StartScan,
    /// Automatically resume launching the local `nfqws2` engine on Tab 2.
    StartDaemon,
}

/// Focused panel within Tab 1 (Strategy Finder) cycled with `Tab` / `Shift+Tab`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FinderFocus
{
    /// Left Strategy Setup interactive form.
    #[default]
    Setup,
    /// Top-right completed strategy scan Results table.
    Results,
    /// Bottom-right Live Scan Log feed.
    Log,
}

/// Focused panel within Tab 2 (Run `nfqws2`) cycled with `Tab` / `Shift+Tab`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RunFocus
{
    /// Center Packet Inspector table.
    #[default]
    Inspector,
    /// Bottom Daemon Log feed.
    Log,
}

/// Focused panel within Tab 3 (Config & Diagnostics) cycled with `Tab` / `Shift+Tab`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConfigFocus
{
    /// Left scrollable `nfqws2.toml` viewer.
    #[default]
    Toml,
    /// Right scrollable temporary `nftables` / WinDivert filter preview.
    Nft,
}

/// Per-tab focused panel and scroll offsets updated via `Tab`, `BackTab`, and vertical keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PanelFocusState
{
    /// Active panel on Tab 1.
    pub finder: FinderFocus,
    /// Active panel on Tab 2.
    pub run: RunFocus,
    /// Active panel on Tab 3.
    pub config: ConfigFocus,
    /// Selected row index inside Tab 1's `Results` table.
    pub finder_results_sel: usize,
    /// Lines scrolled up from the tail inside Tab 1's `Live Scan Log`.
    pub finder_log_scroll: u16,
    /// Lines scrolled up from the tail inside Tab 2's `Daemon Log`.
    pub run_log_scroll: u16,
    /// Top visible line inside Tab 3's `Temporary nftables Script` pane.
    pub nft_scroll: u16,
}

impl PanelFocusState
{
    /// Advances panel focus cyclically within `tab` (`Tab` forward, `Shift+Tab` backward).
    pub fn cycle(&mut self, tab: ActiveTab, forward: bool)
    {
        match tab
        {
            ActiveTab::Finder =>
            {
                self.finder = match (self.finder, forward)
                {
                    (FinderFocus::Setup, true) | (FinderFocus::Log, false) => FinderFocus::Results,
                    (FinderFocus::Results, true) | (FinderFocus::Setup, false) => FinderFocus::Log,
                    (FinderFocus::Log, true) | (FinderFocus::Results, false) => FinderFocus::Setup,
                };
            }
            ActiveTab::Run =>
            {
                self.run = match self.run
                {
                    RunFocus::Inspector => RunFocus::Log,
                    RunFocus::Log => RunFocus::Inspector,
                };
            }
            ActiveTab::Config =>
            {
                self.config = match self.config
                {
                    ConfigFocus::Toml => ConfigFocus::Nft,
                    ConfigFocus::Nft => ConfigFocus::Toml,
                };
            }
            ActiveTab::Speed | ActiveTab::Status | ActiveTab::Hostlist | ActiveTab::Settings =>
            {}
        }
    }
}
