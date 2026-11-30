//! Windows command-line argument quoting and on-demand Win32 UAC (`ShellExecuteExW` `"runas"`) helpers.

/// OS string argument slices formatted safely for Win32 `CommandLineToArgvW` quoting.
use std::ffi::OsStr;
/// Zero-allocation wide-string quoting and UAC executable path references.
use std::path::Path;

/// Encodes one argument according to Win32 `CommandLineToArgvW` escaping rules.
pub fn quote_windows_arg(raw: &OsStr) -> Result<String, String>
{
    let text = raw
        .to_str()
        .ok_or_else(|| "Windows command argument contains non-UTF-8 characters".to_owned())?;
    if text.contains('\0')
    {
        return Err("Windows command argument cannot contain NUL bytes".to_owned());
    }
    let needs_quotes = text.is_empty()
        || text
            .chars()
            .any(|c| c == ' ' || c == '\t' || c == '"');
    if !needs_quotes
    {
        return Ok(text.to_owned());
    }
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in text.chars()
    {
        match ch
        {
            '\\' => backslashes += 1,
            '"' =>
            {
                for _ in 0..(backslashes * 2 + 1)
                {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ =>
            {
                for _ in 0..backslashes
                {
                    out.push('\\');
                }
                out.push(ch);
                backslashes = 0;
            }
        }
    }
    for _ in 0..(backslashes * 2)
    {
        out.push('\\');
    }
    out.push('"');
    Ok(out)
}

/// Joins `args` into a single properly escaped Win32 `lpParameters` string.
pub fn format_windows_params<I, S>(args: I) -> Result<String, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut parts = Vec::new();
    for arg in args
    {
        parts.push(quote_windows_arg(arg.as_ref())?);
    }
    Ok(parts.join(" "))
}

/// Encodes `text` as a NUL-terminated UTF-16 buffer for Win32 `*W` APIs, rejecting interior NULs.
pub fn to_utf16_nul(text: &str) -> Result<Vec<u16>, String>
{
    if text.contains('\0')
    {
        return Err("Windows wide string cannot contain interior NUL bytes".to_owned());
    }
    Ok(text
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect())
}

/// Native Win32 `ShellExecuteExW` `"runas"` launcher supporting hidden background children or TUI relaunch.
#[cfg(windows)]
mod win32
{
    /// OS error code `ERROR_CANCELLED` (`1223`) returned when a user dismisses the UAC prompt.
    const ERROR_CANCELLED: i32 = 1223;
    /// Populate `hProcess` without displaying default shell error popups when caller handles errors.
    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    /// Hide the spawned console window (used for headless elevated daemon children).
    const SW_HIDE: i32 = 0;
    /// Show the spawned window normally (used when relaunching the interactive TUI).
    const SW_SHOWNORMAL: i32 = 1;
    /// Infinite wait timeout passed to `WaitForSingleObject`.
    const INFINITE: u32 = 0xFFFF_FFFF;

    /// C ABI layout matching Win32 `SHELLEXECUTEINFOW` (`shellapi.h`).
    #[repr(C)]
    #[allow(non_snake_case)]
    struct ShellExecuteInfoW
    {
        /// Struct byte size (`size_of::<Self>()`).
        cbSize: u32,
        /// Behavior flags (`SEE_MASK_*`).
        fMask: u32,
        /// Optional owner window handle.
        hwnd: isize,
        /// Shell verb (`"runas"`).
        lpVerb: *const u16,
        /// Executable path pointer.
        lpFile: *const u16,
        /// Command-line parameters pointer (excluding executable).
        lpParameters: *const u16,
        /// Optional working directory pointer.
        lpDirectory: *const u16,
        /// Window visibility flag (`SW_*`).
        nShow: i32,
        /// Shell return handle.
        hInstApp: isize,
        /// Reserved shell ID list pointer.
        lpIDList: *mut std::ffi::c_void,
        /// Optional class string pointer.
        lpClass: *const u16,
        /// Optional class registry key handle.
        hkeyClass: isize,
        /// Optional hotkey word.
        dwHotKey: u32,
        /// Icon or monitor handle union slot.
        hMonitor: isize,
        /// Output handle to the elevated child process when `SEE_MASK_NOCLOSEPROCESS` is set.
        hProcess: isize,
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteExW(exec_info: *mut ShellExecuteInfoW) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
        fn GetExitCodeProcess(process: isize, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: isize) -> i32;
    }

    /// Launches `exe` via Win32 UAC `"runas"`, optionally waiting for its exit status code.
    pub(super) fn spawn_runas(
        exe_w: &[u16],
        params_w: &[u16],
        verb_w: &[u16],
        hide_window: bool,
        wait: bool,
    ) -> Result<Option<u32>, String>
    {
        let mut info = ShellExecuteInfoW {
            cbSize: std::mem::size_of::<ShellExecuteInfoW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            hwnd: 0,
            lpVerb: verb_w.as_ptr(),
            lpFile: exe_w.as_ptr(),
            lpParameters: if params_w.len() <= 1 { std::ptr::null() } else { params_w.as_ptr() },
            lpDirectory: std::ptr::null(),
            nShow: if hide_window { SW_HIDE } else { SW_SHOWNORMAL },
            hInstApp: 0,
            lpIDList: std::ptr::null_mut(),
            lpClass: std::ptr::null(),
            hkeyClass: 0,
            dwHotKey: 0,
            hMonitor: 0,
            hProcess: 0,
        };
        // SAFETY: `info` has valid `cbSize` and NUL-terminated UTF-16 slices outliving `ShellExecuteExW`.
        let ok = unsafe { ShellExecuteExW(&raw mut info) };
        if ok == 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_CANCELLED)
            {
                return Err("UAC elevation cancelled by user".to_owned());
            }
            return Err(format!("UAC elevation failed: {err}"));
        }
        if info.hProcess == 0
        {
            return Ok(None);
        }
        let exit_code = if wait
        {
            // SAFETY: `info.hProcess` is a valid process handle returned by `ShellExecuteExW`.
            unsafe {
                WaitForSingleObject(info.hProcess, INFINITE);
            }
            let mut code: u32 = 0;
            // SAFETY: `code` is writable stack storage receiving the child process exit code.
            let got = unsafe { GetExitCodeProcess(info.hProcess, &raw mut code) };
            if got != 0 { Some(code) } else { None }
        }
        else
        {
            None
        };
        // SAFETY: Always close the returned process handle before returning.
        let _ = unsafe { CloseHandle(info.hProcess) };
        Ok(exit_code)
    }
}

/// Spawns `exe` elevated via Windows UAC `"runas"`, returning child exit code when `wait` is set.
pub fn spawn_elevated_windows<I, S>(
    exe: &Path,
    args: I,
    hide_window: bool,
    wait: bool,
) -> Result<Option<u32>, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let exe_str = exe
        .to_str()
        .ok_or_else(|| "executable path contains non-UTF-8 characters".to_owned())?;
    let exe_w = to_utf16_nul(exe_str)?;
    let params = format_windows_params(args)?;
    let params_w = to_utf16_nul(&params)?;
    let verb_w = to_utf16_nul("runas")?;

    #[cfg(windows)]
    {
        win32::spawn_runas(&exe_w, &params_w, &verb_w, hide_window, wait)
    }
    #[cfg(not(windows))]
    {
        let _ = (exe_w, params_w, verb_w, hide_window, wait);
        Err("UAC elevation is only supported on Windows".to_owned())
    }
}
