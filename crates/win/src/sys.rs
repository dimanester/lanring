//! Small Windows-only helpers shared by the modules.

#![allow(dead_code)]

use std::io;
use std::os::windows::io::{FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};

/// UTF-16 of `s` followed by a NUL, for `PCWSTR` parameters.
pub(crate) fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// A NUL-terminated UTF-16 string from Windows as a Rust string (lossy).
///
/// # Safety
///
/// `p` is null or points to a NUL-terminated UTF-16 string that stays
/// valid during the call.
pub(crate) unsafe fn from_wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: the caller guarantees a NUL-terminated string.
    while unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` elements were just read.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

/// Takes ownership of a handle returned by a `Create*` API. On failure
/// (`INVALID_HANDLE_VALUE` or null) returns the thread's last error, so call
/// this immediately after the API call.
pub(crate) fn owned_handle(h: HANDLE) -> io::Result<OwnedHandle> {
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: `h` is a valid handle that nobody else owns.
        Ok(unsafe { OwnedHandle::from_raw_handle(h) })
    }
}

/// A Win32 error code (as returned by IP Helper functions) as `io::Error`.
pub(crate) fn win32_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}
