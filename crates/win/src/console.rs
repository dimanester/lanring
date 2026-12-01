//! Console control events: Ctrl+C for the command line (SPEC.md §6).
//!
//! [`on_ctrl_c`] installs a handler with `SetConsoleCtrlHandler`. The
//! first Ctrl+C or Ctrl+Break runs the callback and is swallowed, so the
//! process can cancel its work and print partial results; a second one
//! is passed on to the default handler, which ends the process (a way out
//! if the program does not stop). Closing the console window is never
//! intercepted.
//!
//! Windows runs the handler on a thread of its own, so the callback must
//! be `Send + Sync` and should only set a flag or wake something.

use std::io;

/// Installs `callback` for the first Ctrl+C / Ctrl+Break of the process
/// (see the module docs). A later call replaces the callback (and re-arms
/// it). `Unsupported` off Windows.
pub fn on_ctrl_c(callback: impl Fn() + Send + Sync + 'static) -> io::Result<()> {
    #[cfg(windows)]
    return imp::install(Box::new(callback));
    #[cfg(not(windows))]
    {
        let _ = callback;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "lanring-win: only available on Windows",
        ))
    }
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, OnceLock};

    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler,
    };
    use windows_sys::core::BOOL;

    type Callback = Box<dyn Fn() + Send + Sync>;

    /// The installed callback.
    static CALLBACK: OnceLock<Mutex<Option<Callback>>> = OnceLock::new();
    /// Whether the handler is registered with Windows.
    static INSTALLED: AtomicBool = AtomicBool::new(false);
    /// Whether the callback already ran (the next event goes to the
    /// default handler).
    static FIRED: AtomicBool = AtomicBool::new(false);

    pub(super) fn install(cb: Callback) -> io::Result<()> {
        let slot = CALLBACK.get_or_init(|| Mutex::new(None));
        match slot.lock() {
            Ok(mut g) => *g = Some(cb),
            Err(p) => *p.into_inner() = Some(cb),
        }
        FIRED.store(false, Ordering::SeqCst);
        if !INSTALLED.swap(true, Ordering::SeqCst) {
            // SAFETY: `handler` is a plain `extern "system"` function with
            // the PHANDLER_ROUTINE signature that lives for the whole
            // process; it only touches statics. Registering it has no
            // other preconditions.
            let ok = unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
            if ok == 0 {
                INSTALLED.store(false, Ordering::SeqCst);
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Runs on a thread Windows creates for the event. TRUE = handled.
    unsafe extern "system" fn handler(ctrl: u32) -> BOOL {
        if ctrl != CTRL_C_EVENT && ctrl != CTRL_BREAK_EVENT {
            return 0;
        }
        if FIRED.swap(true, Ordering::SeqCst) {
            // Second Ctrl+C: let the default handler end the process.
            return 0;
        }
        let Some(slot) = CALLBACK.get() else {
            return 0;
        };
        let guard = match slot.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        match guard.as_ref() {
            Some(cb) => {
                cb();
                1
            }
            None => 0,
        }
    }
}
