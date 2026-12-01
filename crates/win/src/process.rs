//! Process-level helpers (from RingScan's `ringscan-win`): elevation, UI
//! language, error-dialog suppression, the animation setting; and the
//! process's CPU time (the harness log: is the window idle at rest?).
//!
//! RingScan's "restart as administrator" is not here: LanRing needs no
//! administrator rights (SPEC.md §4.5).

/// Whether the process runs elevated (administrator token,
/// `TokenElevation`). LanRing never asks for it; the About box and the
/// harness log show it.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    return imp::is_elevated();
    #[cfg(not(windows))]
    false
}

/// Whether the user's Windows display language is Ukrainian
/// (`GetUserDefaultUILanguage`, primary language `LANG_UKRAINIAN`).
pub fn ui_lang_ukrainian() -> bool {
    #[cfg(windows)]
    return imp::ui_lang_ukrainian();
    #[cfg(not(windows))]
    false
}

/// Turns off the system's critical-error and open-file dialogs for the
/// whole process (`SetErrorMode(SEM_FAILCRITICALERRORS |
/// SEM_NOOPENFILEERRORBOX)`), so a failing system call returns an error
/// instead of popping up a box. Call once at startup. No-op on other
/// targets.
pub fn disable_error_dialogs() {
    #[cfg(windows)]
    imp::disable_error_dialogs();
}

/// Whether Windows' "Animation effects" setting is on
/// (`SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION)`); the ring's radar
/// and pulses follow it. On when the setting cannot be read, and on other
/// targets.
pub fn client_area_animation() -> bool {
    #[cfg(windows)]
    return imp::client_area_animation();
    #[cfg(not(windows))]
    true
}

/// CPU time this process has used so far (kernel + user,
/// `GetProcessTimes`); `None` when it cannot be read and on other targets.
pub fn cpu_time() -> Option<std::time::Duration> {
    #[cfg(windows)]
    return imp::cpu_time();
    #[cfg(not(windows))]
    None
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SEM_FAILCRITICALERRORS, SEM_NOOPENFILEERRORBOX, SetErrorMode,
    };
    use windows_sys::Win32::System::SystemServices::LANG_UKRAINIAN;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::sys::owned_handle;

    pub(super) fn is_elevated() -> bool {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: the pseudo-handle from GetCurrentProcess needs no closing;
        // `token` is a valid out-pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return false;
        }
        let Ok(token) = owned_handle(token) else {
            return false;
        };
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        // SAFETY: the buffer is a TOKEN_ELEVATION of the size passed.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenElevation,
                (&raw mut elevation).cast::<c_void>(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            )
        };
        ok != 0 && elevation.TokenIsElevated != 0
    }

    pub(super) fn client_area_animation() -> bool {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SPI_GETCLIENTAREAANIMATION, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SystemParametersInfoW,
        };
        let mut on: i32 = 1;
        // SAFETY: SPI_GETCLIENTAREAANIMATION writes one BOOL to the
        // pointer, which points at a live i32.
        let ok = unsafe {
            SystemParametersInfoW(
                SPI_GETCLIENTAREAANIMATION,
                0,
                (&raw mut on).cast::<c_void>(),
                SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS::default(),
            )
        };
        ok == 0 || on != 0
    }

    pub(super) fn ui_lang_ukrainian() -> bool {
        // SAFETY: plain FFI call.
        let lang = unsafe { GetUserDefaultUILanguage() };
        u32::from(lang & 0x3FF) == LANG_UKRAINIAN
    }

    pub(super) fn cpu_time() -> Option<std::time::Duration> {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::GetProcessTimes;
        let zero = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
        // SAFETY: the pseudo handle of this process is always valid; the
        // four FILETIMEs are writable locals.
        let ok = unsafe {
            GetProcessTimes(
                GetCurrentProcess(),
                &mut created,
                &mut exited,
                &mut kernel,
                &mut user,
            )
        };
        if ok == 0 {
            return None;
        }
        let ticks = |f: FILETIME| (u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime);
        // FILETIME counts 100 ns ticks.
        let total = ticks(kernel).saturating_add(ticks(user));
        Some(std::time::Duration::from_nanos(total.saturating_mul(100)))
    }

    pub(super) fn disable_error_dialogs() {
        // SAFETY: plain FFI calls; keep any other bits already set.
        unsafe {
            let old = SetErrorMode(0);
            SetErrorMode(old | SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_queries_do_not_crash() {
        // Not elevated in the automated runs; just exercise the calls.
        let elevated = is_elevated();
        let uk = ui_lang_ukrainian();
        eprintln!("is_elevated = {elevated}, ui_lang_ukrainian = {uk}");
        disable_error_dialogs();
        let cpu = cpu_time();
        #[cfg(windows)]
        assert!(cpu.is_some());
        #[cfg(not(windows))]
        assert!(!elevated && !uk && cpu.is_none());
    }
}
