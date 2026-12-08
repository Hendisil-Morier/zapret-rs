//! Side-effectful Tab 6 Domain Manager mutations, exclude transfers, and daemon reload actions.

/// Wire request enum used to live-reload modified autohostlists or full TOML configs on attached daemons.
use crate::control::Request;
/// Symlink-safe hostlist/TOML editors shared with Web UI and Tab 3 list operations.
use crate::tools::{
    DomainManagerMode, expand_tilde, mutate_exclude_domains_toml, mutate_hostlist_file,
    mutate_profile_domains_toml,
};
/// Tab 6 column focus variant.
use crate::tui::hostlist_tab::HostlistFocus;
/// Mutable top-level TUI state updated by Tab 6 operations.
use crate::tui::state::AppState;
/// Shared TOML update/persist helper and active-TOML fallback resolver.
use crate::tui::web_actions::{commit_updated_toml, resolve_source_toml};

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
            if let Err(err) = mutate_autolist_paths(state, &domain, false)
            {
                state.status_banner = err;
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
            if let Err(err) = mutate_autolist_paths(state, &domain, false)
            {
                state.status_banner = err;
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
            if let Err(err) = mutate_autolist_paths(state, &domain, true)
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

/// Adds or removes `domain` across every configured `autohostlist` file and refreshes UI state.
fn mutate_autolist_paths(state: &mut AppState, domain: &str, add: bool) -> Result<(), String>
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
    state.refresh_autohostlist();
    if changed { Ok(()) } else { Err(format!("{domain} not found in Auto Hostlist")) }
}
