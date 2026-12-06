//! Composable host install and uninstall checkbox/radio options and CLI argument builders.

/// Single selectable row rendered inside Tab 5's Install or Uninstall modal checklist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstallOptionRow
{
    /// Renders `(o)` / `( )` when `true` (exclusive radio option) or `[x]` / `[ ]` otherwise.
    pub is_radio: bool,
    /// Current checked or active state for this option row.
    pub checked: bool,
    /// Human-readable option label shown next to the tick box.
    pub label: &'static str,
}

/// Windows background runner integration mode selectable inside [`HostInstallOptions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WinInstallRunner
{
    /// Install binary, bundled Lua, and WinDivert files without registering Task/Service.
    None,
    /// Register an elevated Windows Scheduled Task (`--task`) for zero-UAC daily runs.
    #[default]
    Task,
    /// Register a `LocalSystem` Windows SCM Service (`--service`).
    Service,
}

/// Composable flags configured via checkboxes inside Tab 5's Install modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostInstallOptions
{
    /// Install to `/usr/local` instead of `~/.local` on Linux.
    pub system_prefix: bool,
    /// Create `nfqws2`, `strat_finder`, `ip2net`, and `mdig` compatibility symlinks on Unix.
    pub symlinks: bool,
    /// Apply `cap_net_admin,cap_net_raw+ep` via `setcap` on Linux (`false` emits `--no-caps`).
    pub grant_caps: bool,
    /// Install and enable `/etc/systemd/system/zapret-rs.service` on Linux (implies `system_prefix`).
    pub systemd: bool,
    /// Selected Windows background integration runner (`None`, `Task`, or `Service`).
    pub win_runner: WinInstallRunner,
    /// Register logon (`--task`) or boot (`--service`) autostart trigger on Windows.
    pub autostart: bool,
    /// Active cursor row index inside [`Self::rows_for`].
    pub selected_row: usize,
}

impl Default for HostInstallOptions
{
    /// Builds conservative host defaults (`~/.local` + symlinks on Unix, `--task` on Windows).
    fn default() -> Self
    {
        Self {
            system_prefix: false,
            symlinks: !cfg!(windows),
            grant_caps: false,
            systemd: false,
            win_runner: WinInstallRunner::Task,
            autostart: false,
            selected_row: 0,
        }
    }
}

impl HostInstallOptions
{
    /// Ordered option rows rendered and clicked for the requested target platform (`is_windows`).
    pub fn rows_for(self, is_windows: bool) -> Vec<InstallOptionRow>
    {
        if is_windows
        {
            vec![
                InstallOptionRow {
                    is_radio: true,
                    checked: self.win_runner == WinInstallRunner::None,
                    label: "Binary + Lua only (no runner)",
                },
                InstallOptionRow {
                    is_radio: true,
                    checked: self.win_runner == WinInstallRunner::Task,
                    label: "Scheduled Task (--task, zero-UAC)",
                },
                InstallOptionRow {
                    is_radio: true,
                    checked: self.win_runner == WinInstallRunner::Service,
                    label: "Windows Service (--service)",
                },
                InstallOptionRow {
                    is_radio: false,
                    checked: self.autostart,
                    label: "Start automatically (--autostart)",
                },
            ]
        }
        else
        {
            vec![
                InstallOptionRow {
                    is_radio: true,
                    checked: !self.system_prefix,
                    label: "User prefix (~/.local)",
                },
                InstallOptionRow {
                    is_radio: true,
                    checked: self.system_prefix,
                    label: "System prefix (/usr/local)",
                },
                InstallOptionRow {
                    is_radio: false,
                    checked: self.symlinks,
                    label: "Compatibility symlinks (--symlinks)",
                },
                InstallOptionRow {
                    is_radio: false,
                    checked: self.grant_caps,
                    label: "Network capabilities (setcap)",
                },
                InstallOptionRow {
                    is_radio: false,
                    checked: self.systemd,
                    label: "Systemd unit (--systemd)",
                },
            ]
        }
    }

    /// Returns ordered option rows for the compiling host OS.
    pub fn rows(self) -> Vec<InstallOptionRow>
    {
        self.rows_for(cfg!(windows))
    }

    /// Steps [`Self::selected_row`] cyclically by `delta`.
    pub fn step_cursor(&mut self, delta: isize)
    {
        let len = self
            .rows()
            .len();
        step_cursor_in(&mut self.selected_row, len, delta);
    }

    /// Clamps `row_override` (or uses [`Self::selected_row`]) and toggles that install option.
    pub fn toggle_at(&mut self, row_override: Option<usize>, is_windows: bool)
    {
        let len = self
            .rows_for(is_windows)
            .len();
        let idx = clamp_toggle_index(&mut self.selected_row, row_override, len);
        self.toggle_row_for(idx, is_windows);
    }

    /// Toggles or selects option row `row`, enforcing CLI mutual-exclusion and dependency rules.
    pub fn toggle_row_for(&mut self, row: usize, is_windows: bool)
    {
        if is_windows
        {
            match row
            {
                0 =>
                {
                    self.win_runner = WinInstallRunner::None;
                    self.autostart = false;
                }
                1 => self.win_runner = WinInstallRunner::Task,
                2 => self.win_runner = WinInstallRunner::Service,
                3 =>
                {
                    self.autostart = !self.autostart;
                    if self.autostart && self.win_runner == WinInstallRunner::None
                    {
                        self.win_runner = WinInstallRunner::Task;
                    }
                }
                _ =>
                {}
            }
            return;
        }
        match row
        {
            0 =>
            {
                self.system_prefix = false;
                self.systemd = false;
            }
            1 => self.system_prefix = true,
            2 => self.symlinks = !self.symlinks,
            3 => self.grant_caps = !self.grant_caps,
            4 =>
            {
                self.systemd = !self.systemd;
                if self.systemd
                {
                    self.system_prefix = true;
                }
            }
            _ =>
            {}
        }
    }

    /// Returns `true` when executing these options requires `sudo` or Windows UAC elevation.
    pub const fn needs_elevation_for(self, is_windows: bool) -> bool
    {
        if is_windows
        {
            !matches!(self.win_runner, WinInstallRunner::None)
        }
        else
        {
            self.system_prefix || self.grant_caps || self.systemd
        }
    }

    /// Returns `true` when executing on the compiling host requires privilege elevation.
    pub const fn needs_elevation(self) -> bool
    {
        self.needs_elevation_for(cfg!(windows))
    }

    /// Builds exact `zapret-rs install ...` arguments for `is_windows`.
    pub fn build_args_for(self, is_windows: bool) -> Vec<&'static str>
    {
        let mut args = vec!["install"];
        if is_windows
        {
            match self.win_runner
            {
                WinInstallRunner::None =>
                {}
                WinInstallRunner::Task => args.push("--task"),
                WinInstallRunner::Service => args.push("--service"),
            }
            if self.autostart && self.win_runner != WinInstallRunner::None
            {
                args.push("--autostart");
            }
            return args;
        }
        if self.system_prefix
        {
            args.extend_from_slice(&["--prefix", "/usr/local"]);
        }
        if self.symlinks
        {
            args.push("--symlinks");
        }
        if !self.grant_caps
        {
            args.push("--no-caps");
        }
        if self.systemd
        {
            args.push("--systemd");
        }
        args
    }

    /// Builds exact `zapret-rs install ...` arguments for the compiling host OS.
    pub fn build_args(self) -> Vec<&'static str>
    {
        self.build_args_for(cfg!(windows))
    }

    /// Concise shell-style command preview rendered inside Tab 5's Install modal.
    pub fn command_preview_for(self, is_windows: bool) -> String
    {
        format!(
            "zapret-rs {}",
            self.build_args_for(is_windows)
                .join(" ")
        )
    }

    /// Short human-readable summary label used in completion status banners.
    pub const fn summary_label(self) -> &'static str
    {
        if cfg!(windows)
        {
            match self.win_runner
            {
                WinInstallRunner::None => "Binary + Lua only",
                WinInstallRunner::Task if self.autostart => "Scheduled Task + autostart",
                WinInstallRunner::Task => "Scheduled Task",
                WinInstallRunner::Service if self.autostart => "Windows Service + autostart",
                WinInstallRunner::Service => "Windows Service",
            }
        }
        else if self.systemd
        {
            "System + systemd (/usr/local)"
        }
        else if self.system_prefix
        {
            "System (/usr/local)"
        }
        else if self.grant_caps
        {
            "User (~/.local + setcap)"
        }
        else
        {
            "User (~/.local)"
        }
    }
}

/// Composable cleanup flags configured via checkboxes inside Tab 5's Uninstall modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostUninstallOptions
{
    /// Remove artifacts under `/usr/local` instead of `~/.local` on Linux.
    pub system_prefix: bool,
    /// Stop, disable, and delete `/etc/systemd/system/zapret-rs.service` on Linux (implies `system_prefix`).
    pub systemd: bool,
    /// Delete registered Windows Scheduled Task (`--task`).
    pub remove_task: bool,
    /// Stop and delete registered Windows SCM Service (`--service`).
    pub remove_service: bool,
    /// Keep the installed `zapret-rs` executable and symlinks (`--keep-bin`).
    pub keep_bin: bool,
    /// Active cursor row index inside [`Self::rows_for`].
    pub selected_row: usize,
}

impl Default for HostUninstallOptions
{
    /// Builds default uninstall options for the compiling host OS.
    fn default() -> Self
    {
        Self::default_for_host(false)
    }
}

impl HostUninstallOptions
{
    /// Builds platform defaults, enabling `--keep-bin` by default when running from an installed `.exe` on Windows.
    pub const fn default_for_host(running_installed: bool) -> Self
    {
        Self {
            system_prefix: false,
            systemd: false,
            remove_task: true,
            remove_service: true,
            keep_bin: cfg!(windows) && running_installed,
            selected_row: 0,
        }
    }

    /// Ordered option rows rendered and clicked for the requested target platform (`is_windows`).
    pub fn rows_for(self, is_windows: bool) -> Vec<InstallOptionRow>
    {
        if is_windows
        {
            vec![
                InstallOptionRow {
                    is_radio: false,
                    checked: self.remove_task,
                    label: "Remove Scheduled Task (--task)",
                },
                InstallOptionRow {
                    is_radio: false,
                    checked: self.remove_service,
                    label: "Remove Windows Service (--service)",
                },
                InstallOptionRow {
                    is_radio: false,
                    checked: self.keep_bin,
                    label: "Keep active .exe (--keep-bin)",
                },
            ]
        }
        else
        {
            vec![
                InstallOptionRow {
                    is_radio: true,
                    checked: !self.system_prefix,
                    label: "User prefix (~/.local)",
                },
                InstallOptionRow {
                    is_radio: true,
                    checked: self.system_prefix,
                    label: "System prefix (/usr/local)",
                },
                InstallOptionRow {
                    is_radio: false,
                    checked: self.systemd,
                    label: "Remove systemd unit (--systemd)",
                },
            ]
        }
    }

    /// Returns ordered option rows for the compiling host OS.
    pub fn rows(self) -> Vec<InstallOptionRow>
    {
        self.rows_for(cfg!(windows))
    }

    /// Steps [`Self::selected_row`] cyclically by `delta`.
    pub fn step_cursor(&mut self, delta: isize)
    {
        let len = self
            .rows()
            .len();
        step_cursor_in(&mut self.selected_row, len, delta);
    }

    /// Clamps `row_override` (or uses [`Self::selected_row`]) and toggles that install option.
    pub fn toggle_at(&mut self, row_override: Option<usize>, is_windows: bool)
    {
        let len = self
            .rows_for(is_windows)
            .len();
        let idx = clamp_toggle_index(&mut self.selected_row, row_override, len);
        self.toggle_row_for(idx, is_windows);
    }

    /// Toggles or selects uninstall row `row`, enforcing `--systemd` -> `/usr/local` implication on Linux.
    pub fn toggle_row_for(&mut self, row: usize, is_windows: bool)
    {
        if is_windows
        {
            match row
            {
                0 => self.remove_task = !self.remove_task,
                1 => self.remove_service = !self.remove_service,
                2 => self.keep_bin = !self.keep_bin,
                _ =>
                {}
            }
            return;
        }
        match row
        {
            0 =>
            {
                self.system_prefix = false;
                self.systemd = false;
            }
            1 => self.system_prefix = true,
            2 =>
            {
                self.systemd = !self.systemd;
                if self.systemd
                {
                    self.system_prefix = true;
                }
            }
            _ =>
            {}
        }
    }

    /// Returns `true` when executing these uninstall flags requires `sudo` or Windows UAC elevation.
    pub const fn needs_elevation_for(self, is_windows: bool) -> bool
    {
        is_windows || self.system_prefix || self.systemd
    }

    /// Returns `true` when executing on the compiling host requires privilege elevation.
    pub const fn needs_elevation(self) -> bool
    {
        self.needs_elevation_for(cfg!(windows))
    }

    /// Builds exact `zapret-rs uninstall ...` arguments for `is_windows`.
    pub fn build_args_for(self, is_windows: bool) -> Vec<&'static str>
    {
        let mut args = vec!["uninstall"];
        if is_windows
        {
            if self.remove_task
            {
                args.push("--task");
            }
            if self.remove_service
            {
                args.push("--service");
            }
            if self.keep_bin
            {
                args.push("--keep-bin");
            }
            return args;
        }
        if self.system_prefix
        {
            args.extend_from_slice(&["--prefix", "/usr/local"]);
        }
        if self.systemd
        {
            args.push("--systemd");
        }
        args
    }

    /// Builds exact `zapret-rs uninstall ...` arguments for the compiling host OS.
    pub fn build_args(self) -> Vec<&'static str>
    {
        self.build_args_for(cfg!(windows))
    }

    /// Concise shell-style command preview rendered inside Tab 5's Uninstall modal.
    pub fn command_preview_for(self, is_windows: bool, self_locked: bool) -> String
    {
        let base = format!(
            "zapret-rs {}",
            self.build_args_for(is_windows)
                .join(" ")
        );
        if is_windows && self_locked && !self.keep_bin
        {
            format!("{base} (+ post-exit .exe cleanup)")
        }
        else
        {
            base
        }
    }

    /// Short human-readable summary label used in completion status banners.
    pub const fn summary_label(self) -> &'static str
    {
        if cfg!(windows)
        {
            if self.keep_bin { "Service/Task + Drivers (kept .exe)" } else { "Full Windows uninstall" }
        }
        else if self.systemd
        {
            "System + systemd (/usr/local)"
        }
        else if self.system_prefix
        {
            "System (/usr/local)"
        }
        else
        {
            "User (~/.local)"
        }
    }
}

/// Advances `selected` cyclically within `0..len` by `delta`.
fn step_cursor_in(selected: &mut usize, len: usize, delta: isize)
{
    *selected = crate::tui::types::step_selection(*selected, len, delta);
}

/// Resolves and clamps the active toggle index into `selected` and returns it.
fn clamp_toggle_index(selected: &mut usize, row_override: Option<usize>, len: usize) -> usize
{
    *selected = row_override
        .unwrap_or(*selected)
        .min(len.saturating_sub(1));
    *selected
}
