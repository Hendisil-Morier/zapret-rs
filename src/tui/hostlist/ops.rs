//! Side-effectful Tab 6 Domain Manager mutations, exclude transfers, and daemon reload actions.

/// Wire request enum used to live-reload modified autohostlists or full TOML configs on attached daemons.
use crate::control::Request;
/// Symlink-safe hostlist/TOML editors and default debug log path helper shared across TUI/Web.
use crate::tools::{
    DomainManagerMode, default_autohostlist_debug_path, expand_tilde, mutate_exclude_domains_toml,
    mutate_hostlist_file, mutate_profile_domains_toml, mutate_sectioned_hostlist_file, write_config_nofollow,
};
/// Surgical single-scalar persistence for `autohostlist_debug` in centralized `config.toml`.
use crate::tui::config::save::save_autohostlist_debug_only;
/// Tab 6 column focus variant.
use crate::tui::hostlist::state::HostlistFocus;
/// Mutable top-level TUI state updated by Tab 6 operations.
use crate::tui::state::AppState;
/// Daemon run status checked to remind users to restart when toggling debug logging mid-run.
use crate::tui::types::RunStatus;

/// Saves `updated_toml` to disk, updates [`AppState`], and returns a daemon reload request.
pub(crate) fn commit_updated_toml(
    state: &mut AppState,
    updated_toml: String,
    label: &str,
) -> Result<Request, String>
{
    let cfg_path = expand_tilde(
        &state
            .finder
            .output_path,
    );
    write_config_nofollow(&cfg_path, &updated_toml)
        .map_err(|err| format!("failed to write {}: {err}", cfg_path.display()))?;
    state.set_active_toml(updated_toml.clone());
    state.status_banner = format!("{label} (saved to {})", cfg_path.display());
    Ok(Request::ReloadConfig { toml: updated_toml })
}

/// Returns the active in-memory `nfqws2.toml` text, falling back to reading `cfg_path` from disk.
pub(crate) fn resolve_source_toml(state: &AppState, cfg_path: &std::path::Path) -> String
{
    if !state
        .config
        .active_toml
        .trim()
        .is_empty()
    {
        state
            .config
            .active_toml
            .clone()
    }
    else
    {
        std::fs::read_to_string(cfg_path).unwrap_or_default()
    }
}

/// Status message displayed across Tab 6 when `nfqws2.toml` lacks active `[[profiles]]`.
pub(crate) const UNCONFIGURED_DOMAINS_MSG: &str =
    "No [[profiles]] in nfqws2.toml yet; scan on Tab 1 or load a config on Tab 3.";

/// Persists an updated `hostlist_exclude_domains` change to `nfqws2.toml` and queues live reload.
fn commit_exclude_mutation(state: &mut AppState, domain: &str, add: bool, label: &str) -> Option<Request>
{
    let cfg_path = expand_tilde(
        &state
            .finder
            .output_path,
    );
    let source = resolve_source_toml(state, &cfg_path);
    match mutate_exclude_domains_toml(&source, domain, add, cfg_path.parent())
        .and_then(|updated| commit_updated_toml(state, updated, label))
    {
        Ok(req) => Some(req),
        Err(err) =>
        {
            state.status_banner = err;
            None
        }
    }
}

/// Deletes the currently highlighted domain in Tab 6 and returns an optional daemon reload request.
pub(crate) fn delete_selected_hostlist_domain(state: &mut AppState) -> Option<Request>
{
    let Some(domain) = state
        .hostlist
        .selected_domain(&state.config)
    else
    {
        state.status_banner = "No domain selected to remove.".to_owned();
        return None;
    };
    if state
        .hostlist
        .focus
        == HostlistFocus::Blacklist
    {
        return commit_exclude_mutation(state, &domain, false, &format!("Removed {domain} from Blacklist"));
    }
    match state
        .config
        .domain_manager_mode
    {
        DomainManagerMode::AutoHostlist =>
        {
            if !remove_selected_auto_domain(state, &domain)
            {
                return None;
            }
            state.status_banner = format!("Removed {domain} from Auto Hostlist");
            Some(Request::ReloadLists)
        }
        DomainManagerMode::ScannedOnly =>
        {
            let cfg_path = expand_tilde(
                &state
                    .finder
                    .output_path,
            );
            let source = resolve_source_toml(state, &cfg_path);
            match mutate_profile_domains_toml(&source, &domain, &[], false, cfg_path.parent()).and_then(
                |updated| commit_updated_toml(state, updated, &format!("Removed {domain} from profiles")),
            )
            {
                Ok(req) => Some(req),
                Err(err) =>
                {
                    state.status_banner = err;
                    None
                }
            }
        }
        DomainManagerMode::CatchAll => None,
        DomainManagerMode::Unconfigured =>
        {
            state.status_banner = UNCONFIGURED_DOMAINS_MSG.to_owned();
            None
        }
    }
}

/// Moves the selected Tab 6 entry between the active target list and Blacklist, returning a reload request.
pub(crate) fn move_selected_hostlist_entry(state: &mut AppState) -> Option<Request>
{
    let domain = state
        .hostlist
        .selected_domain(&state.config)?;
    let mode = state
        .config
        .domain_manager_mode;
    match (
        state
            .hostlist
            .focus,
        mode,
    )
    {
        (HostlistFocus::AutoHostlist, DomainManagerMode::AutoHostlist) =>
        {
            if !remove_selected_auto_domain(state, &domain)
            {
                return None;
            }
            commit_exclude_mutation(state, &domain, true, &format!("Moved {domain} to Blacklist"))
        }
        (HostlistFocus::AutoHostlist, DomainManagerMode::ScannedOnly) =>
        {
            let cfg_path = expand_tilde(
                &state
                    .finder
                    .output_path,
            );
            let source = resolve_source_toml(state, &cfg_path);
            let res = mutate_profile_domains_toml(&source, &domain, &[], false, cfg_path.parent())
                .and_then(|stripped| mutate_exclude_domains_toml(&stripped, &domain, true, cfg_path.parent()))
                .and_then(|updated| {
                    commit_updated_toml(state, updated, &format!("Moved {domain} to Blacklist"))
                });
            match res
            {
                Ok(req) => Some(req),
                Err(err) =>
                {
                    state.status_banner = err;
                    None
                }
            }
        }
        (HostlistFocus::Blacklist, DomainManagerMode::AutoHostlist) =>
        {
            if let Err(err) = mutate_autolist_paths(state, None, &domain, true)
            {
                state.status_banner = err;
                return None;
            }
            commit_exclude_mutation(state, &domain, false, &format!("Moved {domain} to Auto Hostlist"))
        }
        (HostlistFocus::Blacklist, DomainManagerMode::ScannedOnly) =>
        {
            state.status_banner = "Select target [[profiles]] to move this domain.".to_owned();
            None
        }
        (_, DomainManagerMode::CatchAll) =>
        {
            state.status_banner =
                "Catch-all handles all non-blacklisted domains; press 'd' to un-blacklist.".to_owned();
            None
        }
        (_, DomainManagerMode::Unconfigured) =>
        {
            state.status_banner = UNCONFIGURED_DOMAINS_MSG.to_owned();
            None
        }
    }
}

/// Refreshes disk/TOML hostlists and returns [`Request::ReloadLists`] for forwarding to an attached daemon.
pub(crate) fn reload_hostlist_entries(state: &mut AppState) -> Option<Request>
{
    state.refresh_autohostlist();
    state.status_banner = format!(
        "Reloaded {} & Blacklist",
        state
            .config
            .domain_manager_mode
            .label()
    );
    Some(Request::ReloadLists)
}

/// Toggles persistent `autohostlist_debug` logging in `config.toml` between off and the default log path.
pub(crate) fn toggle_autohostlist_debug(state: &mut AppState)
{
    let next = if state
        .daemon_overrides
        .autohostlist_debug
        .is_some()
    {
        None
    }
    else
    {
        let cfg_path = expand_tilde(
            &state
                .finder
                .output_path,
        );
        Some(default_autohostlist_debug_path(Some(&cfg_path)))
    };
    if let Err(err) = save_autohostlist_debug_only(&state.app_config_path, next.as_deref())
    {
        state.status_banner = format!("Save autohostlist_debug failed: {err}");
        return;
    }
    state
        .daemon_overrides
        .autohostlist_debug = next;
    let restart_note = if state
        .run
        .status
        != RunStatus::Stopped
    {
        " (restart daemon to apply)"
    }
    else
    {
        ""
    };
    state.status_banner = match &state
        .daemon_overrides
        .autohostlist_debug
    {
        Some(p) => format!("Autohostlist debug ON: {}{restart_note}", p.display()),
        None => format!("Autohostlist debug OFF{restart_note}"),
    };
}

/// Removes `domain` from the currently highlighted Auto Hostlist section, recording any error banner.
fn remove_selected_auto_domain(state: &mut AppState, domain: &str) -> bool
{
    let sec = state
        .hostlist
        .selected_auto_section(&state.config);
    match mutate_autolist_paths(
        state,
        sec.as_ref()
            .map(Option::as_deref),
        domain,
        false,
    )
    {
        Ok(()) => true,
        Err(err) =>
        {
            state.status_banner = err;
            false
        }
    }
}

/// Adds or removes `domain` (targeting exact `section` when `Some(...)`) across `autohostlist` files.
fn mutate_autolist_paths(
    state: &mut AppState,
    section: Option<Option<&str>>,
    domain: &str,
    add: bool,
) -> Result<(), String>
{
    if state
        .config
        .autohostlist_paths
        .is_empty()
    {
        return Err("Auto Hostlist is off (set Tab 1 Domain Scope to Auto Hostlist first)".to_owned());
    }
    let mut changed = false;
    for path in state
        .config
        .autohostlist_paths
        .clone()
    {
        if let Some(sec) = section
        {
            let prev = state
                .config
                .autohostlist_sectioned
                .len();
            let after = mutate_sectioned_hostlist_file(&path, sec, domain, add)?;
            if add || after.len() < prev
            {
                changed = true;
            }
        }
        else
        {
            let prev = state
                .config
                .autohostlist_entries
                .len();
            let after = mutate_hostlist_file(&path, domain, add)?;
            if add || after.len() < prev
            {
                changed = true;
            }
        }
    }
    state.refresh_autohostlist();
    if changed { Ok(()) } else { Err(format!("{domain} not found in Auto Hostlist")) }
}
