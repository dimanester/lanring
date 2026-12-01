//! Platform seam: every OS action the UI performs other than scanning
//! (which goes through `lanring-engine`) passes through this module, a
//! thin layer over `lanring-win`.
//!
//! * [`ui_lang_ukrainian`]: the Windows display language;
//! * [`Launch`]: the LAN launchers of the host menu (open the web page,
//!   Remote Desktop, SSH, ping, the host's shares, Wake-on-LAN). Their
//!   command lines are built **only** from a validated [`Ipv4Addr`], a
//!   `u16` port or a [`Mac`] ([`Launch::plan`]), never from text that
//!   came from the network or the user, and run the system's own
//!   programs by absolute path (`%SystemRoot%\System32\mstsc.exe`,
//!   `…\OpenSSH\ssh.exe`, `…\PING.EXE`), so a file next to the exe or
//!   on `PATH` cannot stand in for them. Scripted and demo runs never
//!   launch anything: the app only records [`Launch::describe`];
//! * [`open_url`]: an `https://` link (the Support dialog) in the default
//!   browser;
//! * [`on_shell_thread`]: shell calls run on one long-lived thread with a
//!   message loop (RingScan's shell thread), never on the UI thread:
//!   `ShellExecuteEx` on `\\host` waits for the SMB timeout when the
//!   host does not answer;
//! * [`local_time`]: dates as Explorer shows them;
//! * [`save_file_dialog`]: the export dialog (`rfd`).
//!
//! Off Windows the `lanring-win` calls return `Unsupported` errors, so the
//! crate still builds and its unit tests run on Linux.

use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use lanring_core::Mac;

/// Whether Windows' "Animation effects" setting is on (read once per run;
/// always on elsewhere). The ring's radar, pulses and zoom follow it.
pub fn animations_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(lanring_win::process::client_area_animation)
}

/// Is the Windows display language Ukrainian (`GetUserDefaultUILanguage`)?
pub fn ui_lang_ukrainian() -> bool {
    lanring_win::ui_lang_ukrainian()
}

/// Opens an `https://` link in the default browser. Run it on the shell
/// thread; anything but a plain `https://` URL is refused.
pub fn open_url(url: &str) -> io::Result<()> {
    if !url_allowed(url) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "only https links are opened",
        ));
    }
    lanring_win::shell::open_target(url)
}

/// `https://`, no whitespace or control characters (nothing that could
/// pass as a second argument or a different target).
fn url_allowed(url: &str) -> bool {
    url.len() > "https://".len() // net-rules: allow (scheme prefix, not a URL)
        && url.starts_with("https://") // net-rules: allow (scheme prefix, not a URL)
        && !url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '"')
}

/// The web address of a host's port: `http://ip/` for 80 and
/// `https://ip/` for 443, else with the port.
pub fn lan_url(ip: Ipv4Addr, port: u16, tls: bool) -> String {
    match (tls, port) {
        (false, 80) => format!("http://{ip}/"),
        (true, 443) => format!("https://{ip}/"),
        (false, p) => format!("http://{ip}:{p}/"),
        (true, p) => format!("https://{ip}:{p}/"),
    }
}

/// Opens a host's web page in the default browser (shell thread).
pub fn open_lan_url(ip: Ipv4Addr, port: u16, tls: bool) -> io::Result<()> {
    lanring_win::shell::open_target(&lan_url(ip, port, tls))
}

/// One action of the host menu that leaves the app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Launch {
    /// The web page on a port.
    Web { ip: Ipv4Addr, port: u16, tls: bool },
    /// Remote Desktop (`mstsc.exe /v:<ip>`).
    Rdp(Ipv4Addr),
    /// `ssh.exe <ip>` in a new console.
    Ssh(Ipv4Addr),
    /// `ping.exe -t <ip>` in a new console.
    Ping(Ipv4Addr),
    /// The host's shares in Explorer (`\\<ip>`).
    Shares(Ipv4Addr),
    /// A Wake-on-LAN magic packet to `mac`, broadcast to `broadcast:9`.
    Wake { mac: Mac, broadcast: Ipv4Addr },
}

/// How a [`Launch`] runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plan {
    /// `ShellExecuteEx` "open" on a URL or `\\ip`.
    Shell(String),
    /// A system program with its arguments.
    Spawn {
        program: PathBuf,
        args: Vec<String>,
        /// In a new console window.
        console: bool,
    },
    /// Three magic packets, 100 ms apart.
    Wake {
        packet: Vec<u8>,
        broadcast: Ipv4Addr,
    },
}

/// `%SystemRoot%\System32` (`C:\Windows\System32` when the variable is
/// missing).
pub fn system32() -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .filter(|r| Path::new(r).is_absolute())
        .unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(root).join("System32")
}

impl Launch {
    /// The command for this launch, with the system programs under
    /// `system32` (see [`system32`]).
    pub fn plan(&self, system32: &Path) -> Plan {
        match *self {
            Launch::Web { ip, port, tls } => Plan::Shell(lan_url(ip, port, tls)),
            Launch::Shares(ip) => Plan::Shell(format!("\\\\{ip}")),
            Launch::Rdp(ip) => Plan::Spawn {
                program: system32.join("mstsc.exe"),
                args: vec![format!("/v:{ip}")],
                console: false,
            },
            Launch::Ssh(ip) => Plan::Spawn {
                program: system32.join("OpenSSH").join("ssh.exe"),
                args: vec![ip.to_string()],
                console: true,
            },
            Launch::Ping(ip) => Plan::Spawn {
                program: system32.join("PING.EXE"),
                args: vec!["-t".into(), ip.to_string()],
                console: true,
            },
            Launch::Wake { mac, broadcast } => Plan::Wake {
                packet: lanring_core::proto::wol::magic_packet(mac).to_vec(),
                broadcast,
            },
        }
    }

    /// What would run, as one line (the harness log; nothing secret in it).
    pub fn describe(&self) -> String {
        match self.plan(Path::new("System32")) {
            Plan::Shell(t) => format!("open {t}"),
            Plan::Spawn {
                program,
                args,
                console,
            } => {
                let name = program
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let mut s = format!("{name} {}", args.join(" "));
                if console {
                    s.push_str(" (new console)");
                }
                s
            }
            Plan::Wake { broadcast, .. } => match self {
                Launch::Wake { mac, .. } => {
                    format!("wake {mac} via {broadcast}:{}", lanring_win::wol::WOL_PORT)
                }
                _ => String::new(),
            },
        }
    }

    /// Runs the launch (call it on the shell thread).
    pub fn run(&self) -> io::Result<()> {
        if let Launch::Web { ip, port, tls } = *self {
            return open_lan_url(ip, port, tls);
        }
        match self.plan(&system32()) {
            Plan::Shell(t) => lanring_win::shell::open_target(&t),
            Plan::Spawn {
                program,
                args,
                console: true,
            } => lanring_win::shell::spawn_console(&program, &args),
            Plan::Spawn { program, args, .. } => lanring_win::shell::spawn_program(&program, &args),
            Plan::Wake { packet, broadcast } => lanring_win::wol::send_broadcast(
                &packet,
                broadcast,
                lanring_win::wol::WOL_PORT,
                lanring_win::wol::DEFAULT_REPEATS,
                lanring_win::wol::DEFAULT_GAP_MS,
            ),
        }
    }
}

/// Shows the native "Save as" dialog for an export and blocks until it
/// closes; run it on a background thread. `ext` is `csv` or `json`.
pub fn save_file_dialog(title: &str, file_name: &str, ext: &str, filter: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        rfd::FileDialog::new()
            .set_title(title)
            .set_file_name(file_name)
            .add_filter(filter, &[ext])
            .save_file()
    }
    #[cfg(not(windows))]
    {
        let _ = (title, file_name, ext, filter);
        None
    }
}

/// `unix` (seconds since 1970 UTC) as local wall-clock seconds since 1970,
/// for showing dates the way Explorer does: the time zone and the daylight
/// saving rules that applied on that date (`SystemTimeToTzSpecificLocalTimeEx`
/// with the dynamic time zone read once at the first call). Unchanged off
/// Windows or where the conversion fails.
pub fn local_time(unix: i64) -> i64 {
    #[cfg(windows)]
    {
        unix + local_offset::get(unix).unwrap_or(0)
    }
    #[cfg(not(windows))]
    {
        unix
    }
}

#[cfg(windows)]
mod local_offset {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::sync::OnceLock;

    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{
        DYNAMIC_TIME_ZONE_INFORMATION, FileTimeToSystemTime, GetDynamicTimeZoneInformation,
        SystemTimeToFileTime, SystemTimeToTzSpecificLocalTimeEx,
    };

    /// Seconds from 1601-01-01 (FILETIME epoch) to 1970-01-01.
    const EPOCH_DIFF: i64 = 11_644_473_600;
    const TICKS: i64 = 10_000_000;
    /// Cached offsets (per minute: zone offsets and their changes fall on
    /// whole minutes); a details list asks for the same rows every frame.
    const CACHE_MAX: usize = 16_384;

    thread_local! {
        static CACHE: RefCell<HashMap<i64, i64>> = RefCell::new(HashMap::new());
    }

    fn zone() -> Option<&'static DYNAMIC_TIME_ZONE_INFORMATION> {
        static ZONE: OnceLock<Option<DYNAMIC_TIME_ZONE_INFORMATION>> = OnceLock::new();
        ZONE.get_or_init(|| {
            // SAFETY: plain C struct, all zero is a valid value.
            let mut tz: DYNAMIC_TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: `tz` is a valid out pointer.
            let id = unsafe { GetDynamicTimeZoneInformation(&mut tz) };
            (id != u32::MAX).then_some(tz)
        })
        .as_ref()
    }

    /// Local time minus UTC at `unix`, in seconds.
    pub fn get(unix: i64) -> Option<i64> {
        let minute = unix.div_euclid(60);
        if let Some(off) = CACHE.with(|c| c.borrow().get(&minute).copied()) {
            return Some(off);
        }
        let off = compute(minute * 60)?;
        CACHE.with(|c| {
            let mut c = c.borrow_mut();
            if c.len() >= CACHE_MAX {
                c.clear();
            }
            c.insert(minute, off);
        });
        Some(off)
    }

    fn compute(unix: i64) -> Option<i64> {
        let ticks = unix.checked_add(EPOCH_DIFF)?.checked_mul(TICKS)?;
        let ticks = u64::try_from(ticks).ok()?;
        let ft = FILETIME {
            dwLowDateTime: ticks as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        // SAFETY: plain C structs; every pointer is valid for the call.
        unsafe {
            let mut utc: SYSTEMTIME = std::mem::zeroed();
            let mut local: SYSTEMTIME = std::mem::zeroed();
            let mut local_ft: FILETIME = std::mem::zeroed();
            if FileTimeToSystemTime(&ft, &mut utc) == 0
                || SystemTimeToTzSpecificLocalTimeEx(zone()?, &utc, &mut local) == 0
                || SystemTimeToFileTime(&local, &mut local_ft) == 0
            {
                return None;
            }
            let local_ticks =
                (u64::from(local_ft.dwHighDateTime) << 32) | u64::from(local_ft.dwLowDateTime);
            Some((local_ticks as i64 - ticks as i64) / TICKS)
        }
    }
}

/// A job for the shell thread.
type Job = Box<dyn FnOnce() + Send>;

/// Runs `job` on the shell thread (see the module docs), in order with the
/// jobs queued before it. Returns false if the thread could not be started
/// (the job did not run).
pub fn on_shell_thread(job: impl FnOnce() + Send + 'static) -> bool {
    shell_thread::submit(Box::new(job))
}

#[cfg(windows)]
mod shell_thread {
    use std::sync::{OnceLock, mpsc};

    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, GetMessageW, MSG, PM_NOREMOVE, PeekMessageW, PostThreadMessageW,
        TranslateMessage, WM_APP, WM_USER,
    };

    use super::Job;

    /// Thread message that says "jobs are waiting".
    const WM_JOBS: u32 = WM_APP + 1;

    struct Worker {
        tx: mpsc::Sender<Job>,
        thread_id: u32,
    }

    static WORKER: OnceLock<Option<Worker>> = OnceLock::new();

    fn start() -> Option<Worker> {
        let (tx, rx) = mpsc::channel::<Job>();
        let (id_tx, id_rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("lanring-shell".into())
            .spawn(move || {
                // SAFETY: MSG is a plain C struct; all zero is valid.
                let mut msg: MSG = unsafe { std::mem::zeroed() };
                // SAFETY: plain FFI call with a valid MSG out-pointer. This
                // first PeekMessage creates the thread's message queue, so
                // posts made after the id is announced cannot get lost.
                unsafe {
                    PeekMessageW(
                        &mut msg,
                        std::ptr::null_mut(),
                        WM_USER,
                        WM_USER,
                        PM_NOREMOVE,
                    )
                };
                // SAFETY: plain FFI call without arguments.
                let _ = id_tx.send(unsafe { GetCurrentThreadId() });
                loop {
                    // Jobs first: a modal loop inside a previous job may have
                    // swallowed the WM_JOBS that announced them.
                    while let Ok(job) = rx.try_recv() {
                        job();
                    }
                    // SAFETY: as above.
                    let got = unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) };
                    if got == 0 || got == -1 {
                        return;
                    }
                    if msg.hwnd.is_null() && msg.message == WM_JOBS {
                        continue;
                    }
                    // SAFETY: dispatching a message this thread received.
                    unsafe {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }
            })
            .ok()?;
        let thread_id = id_rx.recv().ok()?;
        Some(Worker { tx, thread_id })
    }

    pub(super) fn submit(job: Job) -> bool {
        let Some(w) = WORKER.get_or_init(start) else {
            return false;
        };
        if w.tx.send(job).is_err() {
            return false;
        }
        // SAFETY: posting a thread message to a thread with a queue. If the
        // post fails, the job still runs with the next one.
        unsafe { PostThreadMessageW(w.thread_id, WM_JOBS, 0, 0) };
        true
    }
}

#[cfg(not(windows))]
mod shell_thread {
    use std::sync::{Mutex, OnceLock, mpsc};

    use super::Job;

    /// No shell off Windows: one worker thread runs the jobs in order.
    pub(super) fn submit(job: Job) -> bool {
        static TX: OnceLock<Option<Mutex<mpsc::Sender<Job>>>> = OnceLock::new();
        let tx = TX.get_or_init(|| {
            let (tx, rx) = mpsc::channel::<Job>();
            std::thread::Builder::new()
                .name("lanring-shell".into())
                .spawn(move || {
                    while let Ok(job) = rx.recv() {
                        job();
                    }
                })
                .ok()
                .map(|_| Mutex::new(tx))
        });
        tx.as_ref()
            .and_then(|m| m.lock().ok())
            .is_some_and(|tx| tx.send(job).is_ok())
    }
}

/// What a finished shell call was, for the app to react to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellCall {
    /// A launcher of the host menu.
    Launch,
    /// A link ([`open_url`]): errors get their own text.
    OpenLink,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_https_links_open() {
        assert!(url_allowed("https://send.monobank.ua/jar/4w6egVrfe2"));
        for bad in [
            "http://example.com", // net-rules: allow (test input)
            "https://",           // net-rules: allow (test input)
            "file:///C:/Windows",
            "C:\\Windows\\notepad.exe",
            "https://a b",    // net-rules: allow (test input)
            "https://a\"b",   // net-rules: allow (test input)
            "https://a\u{0}", // net-rules: allow (test input)
            "ms-settings:appsfeatures",
        ] {
            assert!(!url_allowed(bad), "{bad}");
            assert!(open_url(bad).is_err(), "{bad}");
        }
    }

    /// Every launcher's command line is made of the address (and port or
    /// MAC) only, with the system programs by absolute path.
    #[test]
    fn launcher_command_lines() {
        let ip = Ipv4Addr::new(192, 168, 77, 10);
        let sys = Path::new("C:\\Windows\\System32");
        assert_eq!(
            Launch::Web {
                ip,
                port: 80,
                tls: false
            }
            .plan(sys),
            Plan::Shell("http://192.168.77.10/".into()) // net-rules: allow (test input)
        );
        assert_eq!(
            Launch::Web {
                ip,
                port: 8443,
                tls: true
            }
            .plan(sys),
            Plan::Shell("https://192.168.77.10:8443/".into()) // net-rules: allow (test input)
        );
        assert_eq!(
            Launch::Web {
                ip,
                port: 443,
                tls: true
            }
            .plan(sys),
            Plan::Shell("https://192.168.77.10/".into()) // net-rules: allow (test input)
        );
        assert_eq!(
            Launch::Web {
                ip,
                port: 5000,
                tls: false
            }
            .plan(sys),
            Plan::Shell("http://192.168.77.10:5000/".into()) // net-rules: allow (test input)
        );
        assert_eq!(
            Launch::Shares(ip).plan(sys),
            Plan::Shell("\\\\192.168.77.10".into())
        );
        assert_eq!(
            Launch::Rdp(ip).plan(sys),
            Plan::Spawn {
                program: sys.join("mstsc.exe"),
                args: vec!["/v:192.168.77.10".into()],
                console: false
            }
        );
        assert_eq!(
            Launch::Ssh(ip).plan(sys),
            Plan::Spawn {
                program: sys.join("OpenSSH").join("ssh.exe"),
                args: vec!["192.168.77.10".into()],
                console: true
            }
        );
        assert_eq!(
            Launch::Ping(ip).plan(sys),
            Plan::Spawn {
                program: sys.join("PING.EXE"),
                args: vec!["-t".into(), "192.168.77.10".into()],
                console: true
            }
        );
        let mac = Mac([0x02, 0, 0, 0, 0, 0x01]);
        let bcast = Ipv4Addr::new(192, 168, 77, 255);
        match (Launch::Wake {
            mac,
            broadcast: bcast,
        })
        .plan(sys)
        {
            Plan::Wake { packet, broadcast } => {
                assert_eq!(packet.len(), 102);
                assert_eq!(&packet[..6], &[0xFF; 6]);
                assert_eq!(&packet[6..12], &mac.0);
                assert_eq!(broadcast, bcast);
            }
            p => panic!("{p:?}"),
        }
        // Every shell target passes lanring-win's own validation.
        for l in [
            Launch::Web {
                ip,
                port: 8080,
                tls: false,
            },
            Launch::Shares(ip),
        ] {
            match l.plan(sys) {
                Plan::Shell(t) => lanring_win::shell::validate_target(&t).unwrap(),
                p => panic!("{p:?}"),
            }
        }
        assert_eq!(
            Launch::Ping(ip).describe(),
            "PING.EXE -t 192.168.77.10 (new console)"
        );
        assert_eq!(Launch::Rdp(ip).describe(), "mstsc.exe /v:192.168.77.10");
        assert_eq!(Launch::Shares(ip).describe(), "open \\\\192.168.77.10");
        assert_eq!(
            (Launch::Wake {
                mac,
                broadcast: bcast
            })
            .describe(),
            "wake 02:00:00:00:00:01 via 192.168.77.255:9"
        );
        assert!(system32().is_absolute() || cfg!(not(windows)));
    }

    #[test]
    fn local_time_is_a_whole_zone_offset() {
        for unix in [1_768_435_200, 1_783_987_200] {
            let off = local_time(unix) - unix;
            assert!(off.abs() <= 14 * 3600, "{off}");
            assert_eq!(off % 900, 0, "{off}");
            assert_eq!(local_time(unix + 59) - (unix + 59), off);
        }
        #[cfg(not(windows))]
        assert_eq!(local_time(1_768_435_200), 1_768_435_200);
    }

    #[test]
    fn shell_thread_runs_jobs_in_order() {
        let (tx, rx) = std::sync::mpsc::channel();
        for i in 0..5 {
            let tx = tx.clone();
            assert!(on_shell_thread(move || {
                let _ = tx.send(i);
            }));
        }
        let got: Vec<i32> = (0..5)
            .map(|_| rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap())
            .collect();
        assert_eq!(got, vec![0, 1, 2, 3, 4]);
    }
}
