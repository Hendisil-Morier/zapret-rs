//! Centered floating modal popup for granting Linux capabilities (`setcap`) and `sudo` auth.

/// Standard I/O pipe writing for `sudo -S`.
use std::io::Write as _;
/// Subprocess spawning for silent `sudo -n` and `sudo -S` execution.
use std::process::{Command, Stdio};

/// Keyboard event primitives handled while the modal is open.
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
/// `ratatui` overlay (`Clear`), layout, styling, and widget primitives.
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
};

/// Non-interactive `sudo` credential probe shared with `nftables` setup.
use crate::tools::sudo_needs_password;
/// Selectable option row descriptor shared with [`crate::tui::install_modal_ui`].
use crate::tui::install_options::InstallOptionRow;
/// Shared centered popup clamping and keycap styling helpers.
use crate::tui::theme::{clamped_centered_rect, styled_key_hints};
/// Active configurable color palette.
use crate::tui::theme_config::Theme;

/// Operation awaiting confirmation or `sudo` authentication inside [`AuthModal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModalPurpose
{
    /// Grant `cap_net_admin,cap_net_raw+ep` to the running binary and restart seamlessly.
    GrantCaps,
    /// Authenticate `sudo` once so temporary `nftables` rules can be installed for a scan.
    SudoForScan,
    /// Authenticate `sudo` once so temporary `nftables` rules can be installed for live `nfqws2`.
    SudoForDaemon,
    /// Confirm stopping the remote `nfqws2` daemon process over the control socket.
    ConfirmStopDaemon,
    /// Confirm briefly stopping `nfqws2` to measure baseline speed, then restarting and re-testing.
    ConfirmSpeedTest,
    /// Confirm merging newly scanned profiles into existing `nfqws2.toml` rules.
    ConfirmMergeConfig,
    /// Confirm changing OS DNS servers / encrypted DNS (DoH/DoT) to the selected preset.
    ConfirmApplyDns,
    /// Configure and run `zapret-rs install` for the selected user/system target mode.
    InstallHost,
    /// Confirm and run `zapret-rs uninstall` for the selected cleanup scope.
    UninstallHost,
}

/// Outcome produced by [`AuthModal::handle_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModalKeyResult
{
    /// Input consumed; keep modal open.
    KeepOpen,
    /// User dismissed the modal (`Esc` or `Ctrl+c`).
    Close,
    /// User pressed `Enter` to execute the privileged operation.
    Submit,
    /// Move cursor up/down across checklist rows inside Install/Uninstall modals.
    MoveOption(isize),
    /// Toggle or select the currently highlighted checklist option row.
    ToggleOption,
    /// User chose `k` on [`ModalPurpose::ConfirmMergeConfig`] to keep the existing config untouched.
    KeepExisting,
}

/// Overwrites all UTF-8 bytes of `secret` with zeros using volatile writes before clearing.
pub fn zeroize_string(secret: &mut String)
{
    // SAFETY: writing `0u8` (valid ASCII/UTF-8) to every byte in `0..len` preserves valid UTF-8.
    unsafe {
        let bytes = secret.as_bytes_mut();
        for b in bytes.iter_mut()
        {
            std::ptr::write_volatile(b, 0);
        }
    }
    secret.clear();
}

/// Centered floating popup state for capability grants and password-masked `sudo` elevation.
#[derive(Debug)]
pub struct AuthModal
{
    /// Action executed once confirmed/authenticated.
    pub purpose: ModalPurpose,
    /// `true` when `sudo -n true` failed and a password must be entered.
    pub needs_password: bool,
    /// Masked password buffer (zeroized on submit, cancel, and `Drop`).
    password: String,
    /// Command preview displayed inside the popup so the user knows exactly what runs.
    pub command_preview: String,
    /// Optional inline error line shown after a failed authentication attempt.
    pub error: Option<String>,
    /// Interactive option rows rendered inside [`ModalPurpose::InstallHost`] / `UninstallHost`.
    pub options: Vec<InstallOptionRow>,
    /// Highlighted row index inside [`Self::options`].
    pub selected_option: usize,
    /// `true` when checklist navigation has focus over the masked `sudo` password input box.
    pub checklist_focus: bool,
}

impl AuthModal
{
    /// Constructs a floating modal for `purpose`, probing whether `sudo` currently needs a password.
    pub fn open(purpose: ModalPurpose, command_preview: String) -> Self
    {
        Self::with_password_prompt(purpose, command_preview, sudo_needs_password())
    }

    /// Constructs a floating confirmation dialog that requires no `sudo` password entry.
    pub fn confirm(purpose: ModalPurpose, command_preview: String) -> Self
    {
        Self::with_password_prompt(purpose, command_preview, false)
    }

    /// Deterministic constructor used by offline tests to control `needs_password`.
    pub fn with_password_prompt(purpose: ModalPurpose, command_preview: String, needs_password: bool)
    -> Self
    {
        Self {
            purpose,
            needs_password,
            password: String::new(),
            command_preview,
            error: None,
            options: Vec::new(),
            selected_option: 0,
            checklist_focus: true,
        }
    }

    /// Constructs an interactive checkbox/radio Install or Uninstall modal with initial row state.
    pub fn with_options(
        purpose: ModalPurpose,
        command_preview: String,
        needs_password: bool,
        options: Vec<InstallOptionRow>,
        selected_option: usize,
    ) -> Self
    {
        let mut modal = Self::with_password_prompt(purpose, command_preview, needs_password);
        modal.options = options;
        modal.selected_option = selected_option;
        modal
    }

    /// Returns the number of password characters currently typed (for masked rendering).
    pub fn password_len(&self) -> usize
    {
        self.password
            .chars()
            .count()
    }

    /// Takes ownership of the typed password string and zeroizes the modal's internal buffer.
    pub fn take_password(&mut self) -> String
    {
        let out = self
            .password
            .clone();
        zeroize_string(&mut self.password);
        out
    }

    /// Handles keyboard input while this floating modal has focus.
    pub fn handle_key(&mut self, key: KeyEvent) -> ModalKeyResult
    {
        if key
            .modifiers
            .contains(KeyModifiers::CONTROL)
            && key.code == KeyCode::Char('c')
        {
            zeroize_string(&mut self.password);
            return ModalKeyResult::Close;
        }
        if key.code == KeyCode::Esc
        {
            zeroize_string(&mut self.password);
            return ModalKeyResult::Close;
        }
        if key.code == KeyCode::Enter
        {
            return ModalKeyResult::Submit;
        }
        if let Some(res) = crate::tui::install_modal_ui::handle_install_checklist_key(self, key)
        {
            return res;
        }
        let typing_password = self.needs_password
            && (self
                .options
                .is_empty()
                || !self.checklist_focus);
        match key.code
        {
            KeyCode::Char('k' | 'K')
                if !self.needs_password && self.purpose == ModalPurpose::ConfirmMergeConfig =>
            {
                ModalKeyResult::KeepExisting
            }
            KeyCode::Backspace if typing_password =>
            {
                self.password
                    .pop();
                self.error = None;
                ModalKeyResult::KeepOpen
            }
            KeyCode::Char(c)
                if typing_password
                    && !c.is_control()
                    && !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.password
                    .push(c);
                self.error = None;
                ModalKeyResult::KeepOpen
            }
            _ => ModalKeyResult::KeepOpen,
        }
    }

    /// Appends pasted text into the secret password buffer and clears any stale auth error.
    pub(crate) fn append_password(&mut self, text: &str)
    {
        if !self.needs_password
            || (!self
                .options
                .is_empty()
                && self.checklist_focus)
        {
            return;
        }
        self.password
            .push_str(text);
        self.error = None;
    }
}

impl Drop for AuthModal
{
    /// Zeroizes any remaining password bytes before freeing memory.
    fn drop(&mut self)
    {
        zeroize_string(&mut self.password);
    }
}

/// Runs trusted `sudo` without leaving the alternate screen (`sudo -n` if `password` is `None`, or `sudo -S`).
pub fn run_sudo_silent(args: &[&str], password: Option<&str>) -> Result<(), String>
{
    let sudo_bin = crate::runtime::resolve_trusted_system_bin("sudo")
        .map_err(|err| format!("failed to locate trusted sudo: {err}"))?;
    let mut cmd = Command::new(sudo_bin);
    if password.is_some()
    {
        cmd.args(["-S", "-p", ""])
            .args(args)
            .stdin(Stdio::piped());
    }
    else
    {
        cmd.arg("-n")
            .args(args)
            .stdin(Stdio::null());
    }
    let mut child = cmd
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to spawn sudo: {err}"))?;

    if let Some(pw) = password
        && let Some(mut stdin) = child
            .stdin
            .take()
    {
        let _ = stdin.write_all(pw.as_bytes());
        let _ = stdin.write_all(b"\n");
    }
    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed waiting for sudo: {err}"))?;
    if output
        .status
        .success()
    {
        Ok(())
    }
    else
    {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let first = stderr
            .lines()
            .find(|l| {
                !l.trim()
                    .is_empty()
            })
            .unwrap_or("authentication failed");
        Err(first
            .trim()
            .to_owned())
    }
}

/// Returns `(title, summary, border_color, action_hint)` for each auth/confirmation [`ModalPurpose`].
pub(crate) fn auth_modal_metadata(
    purpose: ModalPurpose,
    t: &Theme,
) -> (&'static str, &'static str, Color, &'static str)
{
    let (title, summary) = match purpose
    {
        ModalPurpose::GrantCaps if cfg!(windows) => (
            " Administrator Privileges Required ",
            "WinDivert requires Administrator privileges to capture and inject packets.",
        ),
        ModalPurpose::GrantCaps => (
            " Grant Network Capabilities ",
            "zapret-rs needs CAP_NET_ADMIN and CAP_NET_RAW (without running as root).",
        ),
        ModalPurpose::SudoForScan => (
            " Authenticate sudo for nftables ",
            "Enter sudo password once to install the temporary zapret_strat_finder table.",
        ),
        ModalPurpose::SudoForDaemon => (
            " Authenticate sudo for nftables ",
            "Enter sudo password once to install temporary queue rules for live nfqws2.",
        ),
        ModalPurpose::ConfirmStopDaemon => (
            " Confirm Stop Daemon ",
            "Send stop over the control socket? System traffic interception will cease.",
        ),
        ModalPurpose::ConfirmSpeedTest if cfg!(windows) => (
            " Confirm Before/After Speed Check ",
            "Temporarily stops WinDivert to measure unprotected baseline, then restarts it and re-tests.",
        ),
        ModalPurpose::ConfirmSpeedTest => (
            " Confirm Before/After Speed Check ",
            "Temporarily stops nfqws2 to measure unprotected baseline, then restarts it and re-tests.",
        ),
        ModalPurpose::ConfirmMergeConfig => (
            " Merge Existing nfqws2.toml Profiles? ",
            "Existing profiles are loaded. Merge new strategy results instead of replacing them?",
        ),
        ModalPurpose::ConfirmApplyDns => (
            " Apply OS DNS Preset? ",
            "Update system DNS servers (and DoH/DoT encryption where supported) on active network adapters?",
        ),
        ModalPurpose::InstallHost if cfg!(windows) => (
            " Install zapret-rs on Windows ",
            "Install binary, bundled Lua, WinDivert, and Scheduled Task or Service.",
        ),
        ModalPurpose::InstallHost => (
            " Install zapret-rs on Host ",
            "Install binary, symlinks, bundled Lua scripts, and optional capabilities or systemd.",
        ),
        ModalPurpose::UninstallHost if cfg!(windows) => (
            " Uninstall zapret-rs from Windows ",
            "Remove background Task/Service, WinDivert artifacts, and bundled Lua.",
        ),
        ModalPurpose::UninstallHost => (
            " Uninstall zapret-rs from Host ",
            "Remove installed binary, symlinks, bundled Lua scripts, and systemd unit.",
        ),
    };
    let border_col = match purpose
    {
        ModalPurpose::ConfirmStopDaemon | ModalPurpose::UninstallHost => t.err,
        ModalPurpose::SudoForScan
        | ModalPurpose::SudoForDaemon
        | ModalPurpose::ConfirmSpeedTest
        | ModalPurpose::ConfirmMergeConfig
        | ModalPurpose::ConfirmApplyDns => t.warn,
        ModalPurpose::GrantCaps | ModalPurpose::InstallHost => t.accent_bright,
    };
    let action_hint = match purpose
    {
        ModalPurpose::GrantCaps if cfg!(windows) => "[Enter] Elevate via UAC   [Esc] Dismiss",
        ModalPurpose::GrantCaps => "[Enter] Grant & Restart   [Esc] Dismiss",
        ModalPurpose::SudoForScan | ModalPurpose::SudoForDaemon =>
        {
            "[Enter] Authenticate & Continue   [Esc] Cancel"
        }
        ModalPurpose::ConfirmStopDaemon => "[Enter] Stop Remote Daemon   [Esc] Cancel",
        ModalPurpose::ConfirmSpeedTest => "[Enter] Run Speed Test   [Esc] Cancel",
        ModalPurpose::ConfirmMergeConfig => "[Enter] Merge Profiles   [k] Keep Existing   [Esc] Replace Only",
        ModalPurpose::ConfirmApplyDns => "[Enter] Apply DNS   [Esc] Cancel",
        ModalPurpose::InstallHost => "[Tab] Mode   [Enter] Install   [Esc] Cancel",
        ModalPurpose::UninstallHost => "[Tab] Scope   [Enter] Uninstall   [Esc] Cancel",
    };
    (title, summary, border_col, action_hint)
}

/// Renders a rounded-style popup clear + bold border frame and returns its inner content area.
pub(crate) fn draw_popup_chrome(
    frame: &mut Frame,
    popup: Rect,
    title: &str,
    border_col: Color,
    t: &Theme,
) -> Rect
{
    frame.render_widget(Clear, popup);
    let outer = Block::default()
        .borders(Borders::ALL)
        .border_style(
            Style::default()
                .fg(border_col)
                .add_modifier(Modifier::BOLD),
        )
        .title(Span::styled(
            title,
            Style::default()
                .fg(t.warn_bright)
                .add_modifier(Modifier::BOLD),
        ));
    let inner = outer.inner(popup);
    frame.render_widget(outer, popup);
    inner
}

/// Renders a single-line cursor input box with a titled border inside `area`.
pub(crate) fn draw_cursor_input_box(
    frame: &mut Frame,
    area: Rect,
    title: &str,
    border_col: Color,
    value: &str,
    cursor: usize,
    t: &Theme,
)
{
    let pos = cursor.min(value.len());
    let (before, after) = value.split_at(pos);
    let marker = if pos == value.len() { "_" } else { "|" };
    let cursor_style = Style::default()
        .fg(t.warn_bright)
        .add_modifier(Modifier::BOLD);
    let mut spans =
        vec![Span::styled(before, Style::default().fg(t.text)), Span::styled(marker, cursor_style)];
    if !after.is_empty()
    {
        spans.push(Span::styled(after, Style::default().fg(t.text)));
    }
    let widget = Paragraph::new(Line::from(spans)).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(border_col))
            .title(Span::styled(title, Style::default().fg(t.warn_bright))),
    );
    frame.render_widget(widget, area);
}

/// Renders a simple single-line bordered notice box inside `area`.
pub(crate) fn draw_bordered_notice(frame: &mut Frame, area: Rect, msg: &str, fg: Color, border: Color)
{
    let widget = Paragraph::new(Line::from(Span::styled(msg, Style::default().fg(fg)))).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(border)),
    );
    frame.render_widget(widget, area);
}

/// Renders the middle body (confirmation note, Windows admin banner, or password box) inside `rows[2]`.
fn draw_auth_modal_middle(frame: &mut Frame, area: Rect, modal: &AuthModal, is_confirm: bool, t: &Theme)
{
    if is_confirm
    {
        let note = match modal.purpose
        {
            ModalPurpose::ConfirmMergeConfig =>
            {
                "Choose Merge to update matching slots, Keep Existing to leave disk untouched, or Replace Only to discard old profiles."
            }
            ModalPurpose::ConfirmSpeedTest =>
            {
                "Your unprotected baseline connection will be probed briefly before restarting the engine."
            }
            ModalPurpose::ConfirmApplyDns =>
            {
                "DNS changes affect active network interfaces immediately and can be reverted via the Automatic (DHCP) preset."
            }
            _ => "Packet interception will stop until the daemon is started again.",
        };
        frame.render_widget(
            Paragraph::new(Span::styled(note, Style::default().fg(t.muted))).wrap(Wrap { trim: true }),
            area,
        );
    }
    else if cfg!(windows) && modal.purpose == ModalPurpose::GrantCaps
    {
        draw_bordered_notice(
            frame,
            area,
            " Opens an elevated zapret-rs window via UAC (or register --task for zero-UAC).",
            t.ok_bright,
            t.ok,
        );
    }
    else if cfg!(windows)
        && matches!(modal.purpose, ModalPurpose::InstallHost | ModalPurpose::UninstallHost)
    {
        let msg = if modal.purpose == ModalPurpose::UninstallHost
            && modal
                .command_preview
                .contains("keep active .exe")
        {
            " Removes Task/Service, WinDivert, and Lua via UAC while keeping active .exe."
        }
        else
        {
            " Runs installer with Administrator privileges via UAC prompt."
        };
        draw_bordered_notice(frame, area, msg, t.ok_bright, t.ok);
    }
    else if modal.needs_password
    {
        let masked = "*".repeat(modal.password_len());
        draw_cursor_input_box(frame, area, " sudo password ", t.warn, &masked, masked.len(), t);
    }
    else if matches!(modal.purpose, ModalPurpose::InstallHost | ModalPurpose::UninstallHost)
        && modal
            .command_preview
            .contains("~/.local")
    {
        draw_bordered_notice(
            frame,
            area,
            " Unprivileged user-prefix (~/.local) operation: press Enter to run.",
            t.ok_bright,
            t.ok,
        );
    }
    else
    {
        draw_bordered_notice(
            frame,
            area,
            " sudo credentials cached — press Enter to run immediately",
            t.ok_bright,
            t.ok,
        );
    }
}

/// Computes outer `popup` rect, inner `[rows; 5]`, confirmation flag, and footer hint for [`AuthModal`].
pub(crate) fn auth_modal_layout(area: Rect, purpose: ModalPurpose) -> (Rect, [Rect; 5], bool, &'static str)
{
    let is_confirm = matches!(
        purpose,
        ModalPurpose::ConfirmStopDaemon
            | ModalPurpose::ConfirmSpeedTest
            | ModalPurpose::ConfirmMergeConfig
            | ModalPurpose::ConfirmApplyDns
    );
    let popup = clamped_centered_rect(area, 70, 24, if is_confirm { 11 } else { 13 }, 9);
    let inner = Block::default()
        .borders(Borders::ALL)
        .inner(popup);
    let middle_height = if is_confirm { 2 } else { 3 };
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(middle_height),
            Constraint::Length(1),
            Constraint::Min(1),
        ])
        .split(inner);
    let action_hint = auth_modal_metadata(purpose, &Theme::neon()).3;
    (popup, [rows[0], rows[1], rows[2], rows[3], rows[4]], is_confirm, action_hint)
}

/// Renders popup chrome, header summary, and highlighted command/action preview line.
pub(crate) fn draw_modal_header_and_preview(
    frame: &mut Frame,
    areas: [Rect; 3],
    purpose: ModalPurpose,
    preview_label: &str,
    command_preview: &str,
    t: &Theme,
)
{
    let [popup, summary_area, preview_area] = areas;
    let (title, summary, border_col, _) = auth_modal_metadata(purpose, t);
    draw_popup_chrome(frame, popup, title, border_col, t);
    frame.render_widget(
        Paragraph::new(Span::styled(summary, Style::default().fg(t.text))).wrap(Wrap { trim: true }),
        summary_area,
    );
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(preview_label, Style::default().fg(t.subtle)),
            Span::styled(command_preview, Style::default().fg(t.accent_bright)),
        ]))
        .wrap(Wrap { trim: true }),
        preview_area,
    );
}

/// Renders `modal` as a centered floating overlay on top of the active TUI screen using `t`.
pub fn draw_auth_modal(frame: &mut Frame, modal: &AuthModal, t: &Theme)
{
    if matches!(modal.purpose, ModalPurpose::InstallHost | ModalPurpose::UninstallHost)
        && !modal
            .options
            .is_empty()
    {
        crate::tui::install_modal_ui::draw_install_modal(frame, modal, t);
        return;
    }
    let (popup, rows, is_confirm, action_hint) = auth_modal_layout(frame.area(), modal.purpose);
    let preview_label = if is_confirm { "Action : " } else { "Command: " };
    draw_modal_header_and_preview(
        frame,
        [popup, rows[0], rows[1]],
        modal.purpose,
        preview_label,
        modal
            .command_preview
            .as_str(),
        t,
    );

    draw_auth_modal_middle(frame, rows[2], modal, is_confirm, t);

    if let Some(err) = &modal.error
    {
        frame.render_widget(
            Paragraph::new(Span::styled(err.as_str(), Style::default().fg(t.err_bright))),
            rows[3],
        );
    }

    frame.render_widget(Paragraph::new(Line::from(styled_key_hints(action_hint, t))), rows[4]);
}
