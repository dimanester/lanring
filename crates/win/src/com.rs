//! COM apartment setup (RingScan's `com.rs`, `ComInit` only): the shell
//! calls in [`crate::shell`] want a single-threaded apartment on the
//! calling thread.

use std::io;

use windows_sys::Win32::Foundation::{RPC_E_CHANGED_MODE, S_FALSE, S_OK};
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};

/// `CoInitializeEx(STA)` for the current thread, undone on drop when it
/// was this guard that initialized (or re-entered) COM.
pub(crate) struct ComInit {
    uninit: bool,
}

impl ComInit {
    /// Initializes a single-threaded apartment on this thread (a thread
    /// that is already multi-threaded is fine as it is).
    pub(crate) fn sta() -> io::Result<ComInit> {
        // SAFETY: plain FFI call.
        let hr = unsafe {
            CoInitializeEx(
                std::ptr::null(),
                (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
            )
        };
        match hr {
            S_OK | S_FALSE => Ok(ComInit { uninit: true }),
            // Already a multi-threaded apartment: COM is usable as is.
            RPC_E_CHANGED_MODE => Ok(ComInit { uninit: false }),
            _ => Err(io::Error::from_raw_os_error(hr)),
        }
    }
}

impl Drop for ComInit {
    fn drop(&mut self) {
        if self.uninit {
            // SAFETY: balances the successful CoInitializeEx in `sta`.
            unsafe { CoUninitialize() };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sta_nests_on_one_thread() {
        std::thread::spawn(|| {
            let a = ComInit::sta().expect("first");
            let b = ComInit::sta().expect("nested");
            drop(b);
            drop(a);
        })
        .join()
        .unwrap();
    }
}
