//! Tab 2 (Run `nfqws2`), Tab 3 (Config), and Tab 4 (Speed Test) keyboard handlers.

/// Ordered deduplication when loading learned domains across `hostlist_auto` files.
use std::collections::BTreeSet;

/// Keyboard events handled on Tab 2, Tab 3, Tab 4, and Tab 5.
use crossterm::event::KeyEvent;

/// Validated `AppConfig` parser used to locate configured `hostlist_auto` paths.
use crate::config::AppConfig;
/// Sectioned `autohostlist.txt` reader exposing per-entry `[ssid:...]` / `[gw:...]` tags for Tab 6 badges.
use crate::lists::read_sectioned_hostlist_entries;
/// `~/` path expansion and shared blacklist, autohostlist, and profile-domain helpers.
use crate::tools::{
    DomainManagerMode, configured_autohostlist_paths, detect_domain_manager_mode, expand_tilde,
    extract_exclude_domains, extract_hostlist_domains, extract_profile_targets, extract_targeted_domains,
};

/// Floating confirmation modal built when stopping an attached daemon (`S`).
use crate::tui::modals::auth::{AuthModal, ModalPurpose};
/// Tab 4 target builder used to populate the speed confirmation preview.
use crate::tui::speed::state::{build_scoped_targets, effective_speed_domains};
/// Application state updated by Run and Config key handlers.
use crate::tui::state::AppState;
/// Tab focus enums, scroll helpers, action results, and daemon run lifecycle states.
use crate::tui::types::{
    AppAction, ConfigFocus, RunFocus, RunStatus, adjust_log_scroll_key, adjust_pane_scroll_key,
    pane_max_scroll,
};

impl AppState
{
    /// Handles start/attach, detach/stop, remote commands, log scroll, and inspector keys on Tab 2.
    pub(crate) fn handle_run_key(&mut self, key: KeyEvent) -> AppAction
    {
        let nav = &self
            .keybinds
            .nav;
        if !self
            .inspector
            .detail_open
            && !self
                .inspector
                .filter_editing
            && self.focus.run == RunFocus::Log
            && adjust_log_scroll_key(
                &mut self
                    .focus
                    .run_log_scroll,
                self.run
                    .logs
                    .len(),
                key,
                nav,
            )
        {
            return AppAction::None;
        }
        if let Some(msg) = self
            .inspector
            .handle_key_with_binds(key, &self.keybinds)
        {
            if !msg.is_empty()
            {
                self.status_banner = msg;
            }
            return AppAction::None;
        }
        let r = &self
            .keybinds
            .run;
        if self.run.status == RunStatus::Attached
        {
            if r.stop_or_detach
                .contains(key)
            {
                return AppAction::DetachDaemon;
            }
            if r.restart
                .contains(key)
            {
                return AppAction::RestartDaemon;
            }
            if r.reload
                .contains(key)
            {
                return AppAction::ReloadRemoteLists;
            }
            if r.stop_attached
                .contains(key)
            {
                let pid_label = self
                    .run
                    .remote_meta
                    .as_ref()
                    .map_or_else(|| "remote".to_owned(), |m| format!("PID {}", m.pid));
                let preview = format!("stop nfqws2 ({pid_label}) via control socket");
                self.modal = Some(AuthModal::confirm(ModalPurpose::ConfirmStopDaemon, preview));
                return AppAction::None;
            }
            if r.clear
                .contains(key)
            {
                self.run
                    .counter_baseline = self
                    .run
                    .counters
                    .snapshot();
                self.inspector
                    .clear();
                self.status_banner = "Packet counters and inspector buffer cleared.".to_owned();
            }
            return AppAction::None;
        }
        if r.start_stop
            .contains(key)
        {
            return if self.run.status == RunStatus::Running
            {
                AppAction::StopDaemon
            }
            else
            {
                AppAction::StartDaemon
            };
        }
        if self.run.status == RunStatus::Running
            && r.stop_or_detach
                .contains(key)
        {
            return AppAction::StopDaemon;
        }
        if r.restart
            .contains(key)
        {
            return AppAction::RestartDaemon;
        }
        if r.reload
            .contains(key)
        {
            return AppAction::ReloadConfig;
        }
        if r.clear
            .contains(key)
        {
            self.run
                .counters
                .reset();
            self.run
                .counter_baseline = (0, 0, 0, 0, 0);
            self.inspector
                .clear();
            self.status_banner = "Packet counters and inspector buffer cleared.".to_owned();
        }
        AppAction::None
    }

    /// Handles TOML and `nftables` scrolling, editing, saving, and reloading on Tab 3.
    pub(crate) fn handle_config_key(&mut self, key: KeyEvent) -> AppAction
    {
        let nav = self
            .keybinds
            .nav
            .clone();
        let (tw, th, nw, nh) = self
            .config
            .config_view_dims
            .get();
        let (max_scroll, scroll) = match self
            .focus
            .config
        {
            ConfigFocus::Toml => (
                pane_max_scroll(
                    &self
                        .config
                        .active_toml,
                    tw,
                    th,
                ),
                &mut self
                    .config
                    .toml_scroll,
            ),
            ConfigFocus::Nft =>
            {
                let (_, script) = self.filter_preview();
                (
                    pane_max_scroll(&script, nw, nh),
                    &mut self
                        .focus
                        .nft_scroll,
                )
            }
        };
        if adjust_pane_scroll_key(scroll, max_scroll, key, &nav)
        {
            return AppAction::None;
        }
        let cfg_keys = &self
            .keybinds
            .config;
        if cfg_keys
            .edit
            .contains(key)
        {
            return AppAction::EditConfig;
        }
        if cfg_keys
            .push
            .contains(key)
        {
            return AppAction::PushConfigToDaemon;
        }
        if cfg_keys
            .save
            .contains(key)
        {
            return AppAction::SaveConfig;
        }
        if cfg_keys
            .reload
            .contains(key)
        {
            return AppAction::ReloadConfig;
        }
        AppAction::None
    }

    /// Re-reads `hostlist_auto` paths, learned domains, and `hostlist_exclude` blacklist entries.
    pub fn refresh_autohostlist(&mut self)
    {
        let _ = self.refresh_autohostlist_if_changed();
    }

    /// Re-reads Tab 6 hostlists and returns `true` only when paths or domain entries actually changed.
    pub fn refresh_autohostlist_if_changed(&mut self) -> bool
    {
        let c = &mut self.config;
        let prev_paths = std::mem::take(&mut c.autohostlist_paths);
        let prev_sec = std::mem::take(&mut c.autohostlist_sectioned);
        let prev_auto = std::mem::take(&mut c.autohostlist_entries);
        let prev_excl = std::mem::take(&mut c.exclude_entries);
        let prev_mode = c.domain_manager_mode;
        let prev_targeted = std::mem::take(&mut c.targeted_entries);
        c.profile_targets
            .clear();
        c.domain_manager_mode = DomainManagerMode::Unconfigured;
        let cfg_path = expand_tilde(
            &self
                .finder
                .output_path,
        );
        if !self
            .config
            .active_toml
            .trim()
            .is_empty()
            && let Ok(cfg) = AppConfig::from_toml_str(
                &self
                    .config
                    .active_toml,
                cfg_path.parent(),
            )
        {
            let seen_paths = configured_autohostlist_paths(&cfg);
            let mut domains = BTreeSet::new();
            for path in &seen_paths
            {
                for entry in read_sectioned_hostlist_entries(path)
                {
                    let dup = self
                        .config
                        .autohostlist_sectioned
                        .iter()
                        .any(|e| {
                            e.section == entry.section
                                && e.domain
                                    .eq_ignore_ascii_case(&entry.domain)
                        });
                    if !dup
                    {
                        self.config
                            .autohostlist_sectioned
                            .push(entry.clone());
                    }
                    domains.insert(entry.domain);
                }
            }
            self.config
                .autohostlist_paths = seen_paths;
            self.config
                .autohostlist_entries = domains
                .into_iter()
                .collect();
            self.config
                .exclude_entries = extract_exclude_domains(&cfg);
            self.config
                .domain_manager_mode = detect_domain_manager_mode(&cfg);
            self.config
                .targeted_entries = extract_targeted_domains(&cfg);
            self.config
                .profile_targets = extract_profile_targets(&cfg);
        }
        if self
            .config
            .domain_manager_mode
            == DomainManagerMode::CatchAll
        {
            self.hostlist
                .focus = crate::tui::hostlist::state::HostlistFocus::Blacklist;
        }
        self.hostlist
            .clamp_selection(&self.config);
        prev_paths
            != self
                .config
                .autohostlist_paths
            || prev_auto
                != self
                    .config
                    .autohostlist_entries
            || prev_sec
                != self
                    .config
                    .autohostlist_sectioned
            || prev_excl
                != self
                    .config
                    .exclude_entries
            || prev_mode
                != self
                    .config
                    .domain_manager_mode
            || prev_targeted
                != self
                    .config
                    .targeted_entries
    }

    /// Handles start, cancel, navigation, and clear keys on Tab 4 (Speed Test).
    pub(crate) fn handle_speed_key(&mut self, key: KeyEvent) -> AppAction
    {
        let nav = &self
            .keybinds
            .nav;
        let spd = &self
            .keybinds
            .speed;
        if nav
            .up
            .contains(key)
        {
            self.speed
                .move_selection(-1);
        }
        else if nav
            .down
            .contains(key)
        {
            self.speed
                .move_selection(1);
        }
        else if self
            .speed
            .phase
            .is_running()
            && spd
                .cancel
                .contains(key)
        {
            return AppAction::CancelSpeedTest;
        }
        else if spd
            .start
            .contains(key)
        {
            if self
                .speed
                .phase
                .is_running()
            {
                self.status_banner = "Speed comparison already in progress.".to_owned();
            }
            else
            {
                let eff = effective_speed_domains(
                    &self
                        .finder
                        .domains_input,
                    &self
                        .config
                        .active_toml,
                );
                let count = build_scoped_targets(
                    &eff,
                    &self
                        .finder
                        .prefs
                        .ip_mode
                        .families(),
                )
                .len();
                let preview =
                    format!("stop nfqws2 -> measure {count} target(s) -> start nfqws2 -> re-measure");
                self.modal = Some(AuthModal::confirm(ModalPurpose::ConfirmSpeedTest, preview));
            }
        }
        else if spd
            .clear
            .contains(key)
        {
            if self
                .speed
                .phase
                .is_running()
            {
                self.status_banner = "Cannot clear results while speed test is running.".to_owned();
            }
            else
            {
                self.speed
                    .clear();
                self.status_banner = "Speed test results cleared.".to_owned();
            }
        }
        AppAction::None
    }

    /// Updates `active_toml` and refreshes `parsed_profiles` and `toml_error` validation state.
    pub fn set_active_toml(&mut self, toml: String)
    {
        if toml
            .trim()
            .is_empty()
        {
            self.config
                .parsed_profiles
                .clear();
            self.config
                .hostlist_domains_summary
                .clear();
            self.config
                .toml_error = None;
        }
        else
        {
            match AppConfig::from_toml_str(&toml, None)
            {
                Ok(cfg) =>
                {
                    self.config
                        .parsed_profiles = cfg
                        .profiles
                        .iter()
                        .map(|p| {
                            p.name
                                .clone()
                                .unwrap_or_else(|| format!("profile #{}", p.index))
                        })
                        .collect();
                    self.config
                        .hostlist_domains_summary = extract_hostlist_domains(&cfg).join(", ");
                    self.config
                        .toml_error = None;
                }
                Err(err) =>
                {
                    self.config
                        .parsed_profiles
                        .clear();
                    self.config
                        .hostlist_domains_summary
                        .clear();
                    self.config
                        .toml_error = Some(err.to_string());
                }
            }
        }
        self.config
            .active_toml = toml;
        self.config
            .toml_scroll = 0;
        self.refresh_autohostlist();
    }
}
