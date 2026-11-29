//! Runtime visibility, dwell timer, session mute, and persistent `[hints]` configuration state.

/// Ordered set of permanently dismissed hint keys preserved sparsely in `config.toml`.
use std::collections::BTreeSet;
/// Path resolution for optional custom `~/.config/zapret-rs/hints.toml` overrides.
use std::path::PathBuf;
/// Monotonic focus-dwell timestamps and duration comparisons.
use std::time::{Duration, Instant};

/// Layout bounding box retained for mouse hit-testing against the active hint popup footer.
use ratatui::layout::Rect;
/// Strict serialization/deserialization for `[hints]` inside `config.toml`.
use serde::{Deserialize, Serialize};

/// Relative/tilde path expansion shared with centralized `config.toml` scalar paths.
use crate::tools::expand_tilde;
/// Root `config.toml` relative path resolver used for optional `[hints].file`.
use crate::tui::app_config_import::resolve_import_path;
/// Compiled/overridden hint copy catalog and strongly-typed hint identifiers.
use crate::tui::hints::{HintCatalog, HintEntry, HintId, default_hints_override_path};

/// Built-in dwell delay in milliseconds before `auto` mode opens a contextual hint popup.
pub const DEFAULT_HINT_DWELL_MS: u64 = 1000;

/// Persistent contextual hint display mode stored under `[hints].mode` in `config.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HintsMode
{
    /// Opens hints automatically after resting on a field or panel for `dwell_ms` (default).
    #[default]
    Auto,
    /// Suppresses automatic dwell popups; shows hints only when toggled on demand.
    Manual,
    /// Disables contextual hint popups across sessions until re-enabled in Settings or `config.toml`.
    Off,
}

impl HintsMode
{
    /// Cycles cleanly across `Auto -> Manual -> Off -> Auto`.
    pub const fn next(self) -> Self
    {
        match self
        {
            Self::Auto => Self::Manual,
            Self::Manual => Self::Off,
            Self::Off => Self::Auto,
        }
    }

    /// Returns a human-readable Settings row badge matching this display mode.
    pub const fn label(self) -> &'static str
    {
        match self
        {
            Self::Auto => "Auto (1s dwell)",
            Self::Manual => "Manual (keybind)",
            Self::Off => "Off",
        }
    }
}

/// Persistent `[hints]` configuration loaded from and saved sparsely to `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HintsPrefs
{
    /// Active popup visibility behavior (`auto`, `manual`, or `off`).
    pub mode: HintsMode,
    /// Idle focus duration in milliseconds before `auto` mode reveals a hint.
    pub dwell_ms: u64,
    /// Set of dotted `"section.field"` keys permanently hidden by the user.
    pub dismissed: BTreeSet<String>,
    /// Optional explicit user `hints.toml` path overriding `~/.config/zapret-rs/hints.toml`.
    pub file: Option<String>,
}

impl Default for HintsPrefs
{
    /// Returns built-in defaults (`auto`, `1000` ms dwell, empty dismissed set, default override path).
    fn default() -> Self
    {
        Self {
            mode: HintsMode::Auto,
            dwell_ms: DEFAULT_HINT_DWELL_MS,
            dismissed: BTreeSet::new(),
            file: None,
        }
    }
}

impl HintsPrefs
{
    /// Returns `true` when `id` has been permanently hidden inside `dismissed`.
    pub fn is_dismissed(&self, id: HintId) -> bool
    {
        self.dismissed
            .contains(id.key())
    }

    /// Marks `id` permanently hidden; returns `true` when newly inserted.
    pub fn dismiss_forever(&mut self, id: HintId) -> bool
    {
        self.dismissed
            .insert(
                id.key()
                    .to_owned(),
            )
    }

    /// Clears all permanently hidden hint IDs and restores `Auto` mode if previously `Off`.
    pub fn reset_dismissed(&mut self) -> usize
    {
        let count = self
            .dismissed
            .len();
        self.dismissed
            .clear();
        if self.mode == HintsMode::Off
        {
            self.mode = HintsMode::Auto;
        }
        count
    }

    /// Returns configured dwell timeout clamped to at least 100 ms in `auto` mode.
    pub const fn dwell_duration(&self) -> Duration
    {
        let ms = if self.dwell_ms < 100 { 100 } else { self.dwell_ms };
        Duration::from_millis(ms)
    }

    /// Resolves `self.file` relative to `base_dir`, falling back to `~/.config/zapret-rs/hints.toml`.
    pub fn resolved_override_path(&self, base_dir: Option<&std::path::Path>) -> PathBuf
    {
        self.file
            .as_deref()
            .and_then(|spec| resolve_import_path(spec, base_dir, expand_tilde))
            .unwrap_or_else(default_hints_override_path)
    }
}

/// Interactive hint popup runtime state stored inside [`crate::tui::AppState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HintState
{
    /// Persistent `[hints]` mode, dwell delay, override file, and permanently hidden keys.
    pub prefs: HintsPrefs,
    /// Loaded contextual hint catalog combining compiled defaults and optional disk overrides.
    pub catalog: HintCatalog,
    /// Currently tracked contextual hint identifier under focus, when applicable.
    pub target: Option<HintId>,
    /// Monotonic instant when focus settled on `target` (`None` while paused or manually closed).
    pub since: Option<Instant>,
    /// `true` while the floating contextual hint popup is visible on screen.
    pub visible: bool,
    /// `true` when the currently displayed popup was opened on demand via the toggle key.
    pub manual_open: bool,
    /// `true` once the user hides hints for the remainder of the current TUI session.
    pub session_muted: bool,
    /// Screen rectangle of the `[Hide]` chip rendered in the current frame for mouse clicks.
    pub hide_chip_rect: Option<Rect>,
    /// Screen rectangle of the `[Never]` chip rendered in the current frame for mouse clicks.
    pub never_chip_rect: Option<Rect>,
    /// Screen rectangle of the `[Mute All]` chip rendered in the current frame for mouse clicks.
    pub mute_all_chip_rect: Option<Rect>,
}

impl Default for HintState
{
    /// Arms the startup 1-second focus dwell timer with embedded hint copy.
    fn default() -> Self
    {
        Self::from_startup(HintsPrefs::default(), HintCatalog::embedded())
    }
}

impl HintState
{
    /// Constructs runtime hint state from resolved `[hints]` preferences and loaded catalog.
    pub fn from_startup(prefs: HintsPrefs, catalog: HintCatalog) -> Self
    {
        Self {
            prefs,
            catalog,
            target: None,
            since: Some(Instant::now()),
            visible: false,
            manual_open: false,
            session_muted: false,
            hide_chip_rect: None,
            never_chip_rect: None,
            mute_all_chip_rect: None,
        }
    }

    /// Returns compiled or user-overridden copy for the active hint when open.
    pub fn active_entry(&self) -> Option<(HintId, &HintEntry)>
    {
        if !self.visible
        {
            return None;
        }
        let id = self.target?;
        let entry = self
            .catalog
            .get(id)?;
        Some((id, entry))
    }

    /// Closes any open popup and re-arms the automatic dwell timer when `auto` mode is active.
    pub fn reset_dwell(&mut self, target: Option<HintId>, now: Instant)
    {
        self.visible = false;
        self.manual_open = false;
        self.target = target;
        self.since = self
            .should_arm_auto()
            .then_some(now);
    }

    /// Hides the popup and silences automatic dwell popups for the rest of this session.
    pub fn dismiss_for_session(&mut self)
    {
        self.visible = false;
        self.manual_open = false;
        self.session_muted = true;
        self.since = None;
    }

    /// Marks the currently targeted hint permanently dismissed and closes the popup.
    pub fn dismiss_current_forever(&mut self) -> Option<HintId>
    {
        let id = self.target?;
        self.prefs
            .dismiss_forever(id);
        self.visible = false;
        self.manual_open = false;
        self.since = None;
        Some(id)
    }

    /// Switches persistent mode to [`HintsMode::Off`] and closes the active popup cleanly.
    pub fn mute_all_forever(&mut self)
    {
        self.prefs
            .mode = HintsMode::Off;
        self.visible = false;
        self.manual_open = false;
        self.since = None;
    }

    /// Opens or closes the contextual hint popup on demand via the global toggle keybind.
    ///
    /// Closing a visible popup returns `false`. Opening when closed clears `session_muted` if set,
    /// records `target`, and displays the hint even in `Manual` mode or on dismissed fields (`true`).
    pub fn toggle(&mut self, target: Option<HintId>, now: Instant) -> bool
    {
        if self.visible
        {
            self.visible = false;
            self.manual_open = false;
            self.since = None;
            return false;
        }
        if self.session_muted
        {
            self.session_muted = false;
        }
        self.target = target;
        if target.is_some()
        {
            self.visible = true;
            self.manual_open = true;
            self.since = Some(now);
            return true;
        }
        false
    }

    /// Updates visibility from elapsed dwell time, closing popups when suppressed by modals or editors.
    pub fn poll(&mut self, target: Option<HintId>, suppressed: bool, now: Instant)
    {
        if suppressed || target.is_none()
        {
            self.visible = false;
            self.manual_open = false;
            self.target = target;
            self.since = None;
            return;
        }
        if self.target != target
        {
            self.reset_dwell(target, now);
            return;
        }
        if self.visible || !self.should_arm_auto()
        {
            return;
        }
        let Some(id) = target
        else
        {
            return;
        };
        if self
            .prefs
            .is_dismissed(id)
        {
            return;
        }
        let Some(since) = self.since
        else
        {
            self.since = Some(now);
            return;
        };
        if now.saturating_duration_since(since)
            >= self
                .prefs
                .dwell_duration()
        {
            self.visible = true;
            self.manual_open = false;
        }
    }

    /// Returns `true` when focus changes should arm the automatic dwell clock.
    fn should_arm_auto(&self) -> bool
    {
        !self.session_muted
            && self
                .prefs
                .mode
                == HintsMode::Auto
    }
}
