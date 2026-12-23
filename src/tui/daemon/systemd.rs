//! Systemd unit management and journal failure diagnostics for `zapret-rs.service`.

/// Unit file presence check under standard systemd unit directories.
use std::path::Path;
/// Subprocess execution for `systemctl` restarts and `journalctl` failure inspection.
use std::process::{Command, Stdio};

/// Trusted system binary resolution preventing `PATH` hijacking on `sudo`/`systemctl`/`journalctl`.
use crate::runtime::resolve_trusted_system_bin;
/// Passwordless `sudo` probe for unprivileged TUI sessions launching `systemd` units.
use crate::tools::sudo_needs_password;
/// Shared launcher outcome enum and active-config sync/socket attach helpers.
use crate::tui::daemon::launch::{
    DaemonLaunchOutcome, SocketAttachResult, sync_active_toml_to_disk, wait_and_attach_socket_typed,
};
/// Mutable TUI application state holding active config and UID.
use crate::tui::state::AppState;
/// Tab 2 remote attach session handle.
use crate::tui::tab2_session::Tab2Session;

/// Returns `true` when the `zapret-rs.service` systemd unit is installed on this host.
pub(crate) fn has_systemd_unit() -> bool
{
    Path::new("/etc/systemd/system/zapret-rs.service").is_file()
        || Path::new("/usr/lib/systemd/system/zapret-rs.service").is_file()
}

/// Extracts the most specific error line from `journalctl -u zapret-rs.service -o cat` output.
pub fn extract_systemd_failure_detail(journal: &str) -> Option<String>
{
    let lines: Vec<&str> = journal
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let is_wrapper = |l: &str| {
        l.starts_with("Started zapret-rs")
            || l.starts_with("Scheduled restart job")
            || l.starts_with("Stopped zapret-rs")
            || l.contains("Main process exited")
            || l.contains("Failed with result")
    };
    lines
        .iter()
        .rev()
        .find(|l| {
            !is_wrapper(l) && (l.contains("error") || l.contains("denied") || l.contains("No such file"))
        })
        .or_else(|| {
            lines
                .iter()
                .rev()
                .find(|l| !is_wrapper(l))
        })
        .map(|s| (*s).to_owned())
}

/// Queries recent journal lines for `zapret-rs.service` when startup times out before socket bind.
#[cfg(not(windows))]
fn diagnose_systemd_failure() -> Option<String>
{
    let jctl = resolve_trusted_system_bin("journalctl").ok()?;
    let out = Command::new(jctl)
        .args(["-u", "zapret-rs.service", "-n", "10", "--no-pager", "-o", "cat"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    extract_systemd_failure_detail(&text).map(|detail| format!("zapret-rs.service failed: {detail}"))
}

/// Starts (or restarts if still deactivating) `zapret-rs.service` via trusted `systemctl` and attaches.
pub(crate) fn start_via_systemd(
    state: &mut AppState,
    session_tab2: &mut Option<Tab2Session>,
) -> DaemonLaunchOutcome
{
    if !state
        .config
        .active_toml
        .trim()
        .is_empty()
        && let Err(outcome) = sync_active_toml_to_disk(state)
    {
        return outcome;
    }
    if state
        .status
        .uid
        != 0
        && sudo_needs_password()
    {
        return DaemonLaunchOutcome::NeedSudo("sudo systemctl restart zapret-rs.service".to_owned());
    }
    let systemctl_bin = match resolve_trusted_system_bin("systemctl")
    {
        Ok(p) => p,
        Err(err) => return DaemonLaunchOutcome::Failed(format!("cannot locate trusted systemctl: {err}")),
    };
    let output = if state
        .status
        .uid
        == 0
    {
        Command::new(&systemctl_bin)
            .args(["restart", "zapret-rs.service"])
            .stdin(Stdio::null())
            .output()
    }
    else
    {
        let sudo_bin = match resolve_trusted_system_bin("sudo")
        {
            Ok(p) => p,
            Err(err) => return DaemonLaunchOutcome::Failed(format!("cannot locate trusted sudo: {err}")),
        };
        Command::new(&sudo_bin)
            .arg("-n")
            .arg("--")
            .arg(&systemctl_bin)
            .args(["restart", "zapret-rs.service"])
            .stdin(Stdio::null())
            .output()
    };
    match output
    {
        Ok(out)
            if out
                .status
                .success() =>
        {}
        Ok(out) =>
        {
            let err = String::from_utf8_lossy(&out.stderr)
                .trim()
                .to_owned();
            return DaemonLaunchOutcome::Failed(
                if err.is_empty() { "systemctl restart zapret-rs.service failed".to_owned() } else { err },
            );
        }
        Err(err) => return DaemonLaunchOutcome::Failed(format!("failed to invoke systemctl: {err}")),
    }

    match wait_and_attach_socket_typed(state, session_tab2)
    {
        SocketAttachResult::Attached => DaemonLaunchOutcome::Attached,
        SocketAttachResult::AttachFailed(msg) => DaemonLaunchOutcome::Failed(msg),
        SocketAttachResult::TimedOut =>
        {
            let fallback = "zapret-rs.service started, but control socket did not appear in time";
            #[cfg(not(windows))]
            let msg = diagnose_systemd_failure().unwrap_or_else(|| fallback.to_owned());
            #[cfg(windows)]
            let msg = fallback.to_owned();
            DaemonLaunchOutcome::Failed(msg)
        }
    }
}
