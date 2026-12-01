//! Shell calls of the GUI (RingScan's `shell.rs`, trimmed): open a web
//! page or a `\\host` share listing, start a console program (SSH, ping)
//! or a GUI program (Remote Desktop), and the clipboard.
//!
//! * [`open_target`] passes a validated target to `ShellExecuteExW`
//!   ("open"): only `http://` / `https://` URLs and `\\<IPv4>` UNC hosts,
//!   with no whitespace, quotes or control characters, so nothing typed
//!   or received can become a second argument or a local file.
//! * [`spawn_console`] starts a program in a new console window
//!   (`CREATE_NEW_CONSOLE`), [`spawn_program`] without one. The caller
//!   gives the absolute path of a system program and its arguments.
//! * [`copy_to_clipboard`] puts text on the clipboard as `CF_UNICODETEXT`.
//!
//! COM: [`open_target`] initializes a single-threaded apartment on the
//! calling thread if needed and deliberately leaves it initialized
//! ([`ensure_com`]), because the shell may finish parts of the request
//! (an Explorer window) after the call returns. The GUI makes these calls
//! on its shell thread, never on the UI thread: `ShellExecuteEx` can block
//! for seconds (an unreachable `\\host` waits for the SMB timeout).

use std::io;
use std::net::Ipv4Addr;
use std::path::Path;

/// Longest target [`open_target`] accepts.
pub const MAX_TARGET_LEN: usize = 2048;

/// Why [`validate_target`] refused a target, as an `InvalidInput` error.
fn refuse(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why.to_string())
}

/// Checks a target for [`open_target`]: an `http://` or `https://` URL
/// with something after the scheme, or `\\` followed by an IPv4 literal;
/// no whitespace, control characters, quotes or `<>|^` anywhere, at most
/// [`MAX_TARGET_LEN`] bytes.
pub fn validate_target(target: &str) -> io::Result<()> {
    if target.len() > MAX_TARGET_LEN {
        return Err(refuse("target too long"));
    }
    if target
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '<' | '>' | '|' | '^'))
    {
        return Err(refuse("target contains a forbidden character"));
    }
    if let Some(host) = target.strip_prefix("\\\\") {
        return host
            .parse::<Ipv4Addr>()
            .map(drop)
            .map_err(|_| refuse("a UNC target must be \\\\ and an IPv4 address"));
    }
    let rest = target
        .strip_prefix("https://") // net-rules: allow (scheme prefix, not a URL)
        .or_else(|| target.strip_prefix("http://")) // net-rules: allow (scheme prefix, not a URL)
        .ok_or_else(|| refuse("only http(s) URLs and \\\\host targets are opened"))?;
    if rest.is_empty() || rest.starts_with('/') {
        return Err(refuse("the URL has no host"));
    }
    Ok(())
}

/// Opens a validated target (see [`validate_target`]) with the shell:
/// a URL in the default browser, `\\ip` in Explorer (the host's shares).
pub fn open_target(target: &str) -> io::Result<()> {
    validate_target(target)?;
    #[cfg(windows)]
    return imp::shell_execute("open", target);
    #[cfg(not(windows))]
    Err(crate::wsa::unsupported())
}

/// COM for shell calls on this thread, intentionally left initialized
/// (see the module docs). No-op off Windows.
pub fn ensure_com() {
    #[cfg(windows)]
    imp::ensure_com();
}

/// Starts `exe` (an absolute path) with `args` in a new console window
/// (`CREATE_NEW_CONSOLE`) and returns at once; the program runs on its
/// own. For console programs such as `ssh.exe` and `ping.exe`.
pub fn spawn_console(exe: &Path, args: &[String]) -> io::Result<()> {
    spawn(exe, args, true)
}

/// Starts `exe` (an absolute path) with `args` without a new console and
/// returns at once. For GUI programs such as `mstsc.exe`.
pub fn spawn_program(exe: &Path, args: &[String]) -> io::Result<()> {
    spawn(exe, args, false)
}

fn spawn(exe: &Path, args: &[String], new_console: bool) -> io::Result<()> {
    if !exe.is_absolute() {
        return Err(refuse("the program path must be absolute"));
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new(exe);
        cmd.args(args);
        if new_console {
            cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NEW_CONSOLE);
        }
        // The child runs on its own; dropping the handle does not end it.
        cmd.spawn().map(drop)
    }
    #[cfg(not(windows))]
    {
        let _ = (args, new_console);
        Err(crate::wsa::unsupported())
    }
}

/// Puts `text` on the clipboard as `CF_UNICODETEXT`.
pub fn copy_to_clipboard(text: &str) -> io::Result<()> {
    #[cfg(windows)]
    return imp::copy_to_clipboard(text);
    #[cfg(not(windows))]
    {
        let _ = text;
        Err(crate::wsa::unsupported())
    }
}

#[cfg(windows)]
mod imp {
    use std::io;

    use windows_sys::Win32::Foundation::{GlobalFree, HANDLE};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
    };
    use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
    use windows_sys::Win32::UI::Shell::{SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    use crate::com::ComInit;
    use crate::sys::wide_z;

    pub(super) fn ensure_com() {
        if let Ok(guard) = ComInit::sta() {
            std::mem::forget(guard);
        }
    }

    pub(super) fn shell_execute(verb: &str, file: &str) -> io::Result<()> {
        ensure_com();
        let verb = wide_z(verb);
        let file = wide_z(file);
        // SAFETY: plain data; all-zero is a valid "unset" for every field.
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.nShow = SW_SHOWNORMAL;
        // SAFETY: all string pointers stay alive until the call returns.
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Holds the clipboard open; closes it on drop.
    struct OpenedClipboard;

    impl OpenedClipboard {
        /// Another process may hold the clipboard for a moment: retry
        /// briefly.
        fn open() -> io::Result<OpenedClipboard> {
            let mut attempt = 0;
            loop {
                // SAFETY: plain FFI call (no owner window).
                if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
                    return Ok(OpenedClipboard);
                }
                if attempt == 20 {
                    return Err(io::Error::last_os_error());
                }
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }

    impl Drop for OpenedClipboard {
        fn drop(&mut self) {
            // SAFETY: we opened it.
            unsafe { CloseClipboard() };
        }
    }

    pub(super) fn copy_to_clipboard(text: &str) -> io::Result<()> {
        let wide = wide_z(text);
        let bytes = wide.len() * 2;
        let _clip = OpenedClipboard::open()?;
        // SAFETY: the clipboard is open.
        if unsafe { EmptyClipboard() } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: plain FFI call.
        let mem = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes) };
        if mem.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `mem` is a fresh movable block of `bytes` bytes.
        let dst = unsafe { GlobalLock(mem) };
        if dst.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: we still own `mem`.
            unsafe { GlobalFree(mem) };
            return Err(err);
        }
        // SAFETY: `dst` is writable for `bytes` bytes; regions do not
        // overlap.
        unsafe {
            std::ptr::copy_nonoverlapping(wide.as_ptr(), dst.cast::<u16>(), wide.len());
            GlobalUnlock(mem);
        }
        // SAFETY: on success the system owns `mem`; on failure we free it.
        if unsafe { SetClipboardData(u32::from(CF_UNICODETEXT), mem as HANDLE) }.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: still ours.
            unsafe { GlobalFree(mem) };
            return Err(err);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_lan_urls_and_unc_hosts_pass() {
        for ok in [
            "http://192.168.77.1/",        // net-rules: allow (test input)
            "https://192.168.77.10:8443/", // net-rules: allow (test input)
            "http://192.168.77.10:8080/",  // net-rules: allow (test input)
            "https://github.com/dimanester/lanring",
            "\\\\192.168.77.20",
        ] {
            assert!(validate_target(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "http://",    // net-rules: allow (test input)
            "https:///x", // net-rules: allow (test input)
            "file:///C:/Windows",
            "C:\\Windows\\notepad.exe",
            "notepad.exe",
            "\\\\server\\share",
            "\\\\192.168.77.20\\c$",
            "\\\\192.168.77.256",
            "http://a b",     // net-rules: allow (test input)
            "http://a\"b",    // net-rules: allow (test input)
            "http://a\u{0}b", // net-rules: allow (test input)
            "http://a\tb",    // net-rules: allow (test input)
            "http://a|b",     // net-rules: allow (test input)
            "ms-settings:appsfeatures",
        ] {
            let e = validate_target(bad).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{bad}");
            assert!(open_target(bad).is_err(), "{bad}");
        }
        let long = format!("http://{}", "a".repeat(MAX_TARGET_LEN));
        assert!(validate_target(&long).is_err());
    }

    #[test]
    fn relative_programs_are_refused() {
        for f in [spawn_console, spawn_program] {
            let e = f(Path::new("ping.exe"), &[]).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        }
    }

    /// `spawn_program` starts the program with its arguments (no console
    /// window: the child shares the test's console).
    #[cfg(windows)]
    #[test]
    fn spawn_program_runs_a_system_program() {
        let dir = crate::test_util::Scratch::new("spawn");
        let out = dir.path().join("out.txt");
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        let cmd = Path::new(&root).join("System32").join("cmd.exe");
        let target = out.to_string_lossy().into_owned();
        spawn_program(
            &cmd,
            &["/c".into(), "type".into(), "nul".into(), ">".into(), target],
        )
        .expect("spawn");
        let started = std::time::Instant::now();
        while !out.exists() {
            assert!(started.elapsed().as_secs() < 10, "no output file");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    #[cfg(windows)]
    #[test]
    fn clipboard_round_trip_does_not_fail() {
        // Only checks the call; the content is the user's, so it is not
        // read back or restored (the test runs on the build host only).
        if std::env::var_os("LANRING_CLIPBOARD_TEST").is_some() {
            copy_to_clipboard("LanRing clipboard test").expect("clipboard");
        }
        ensure_com();
    }
}
