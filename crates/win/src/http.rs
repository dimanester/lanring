//! Bounded HTTP and HTTPS GETs to LAN devices (SPEC.md §1.2 `http`, §3).
//!
//! Both functions return the **raw response** in one shape: the status
//! line and the header lines, each ending in CRLF, an empty line, then
//! the body, at most `cap` bytes in total (a longer response is cut, not
//! an error). Parsing (status, headers, chunked bodies, `<title>`) is
//! `lanring-core::proto::http`'s job.
//!
//! * [`http_get`] speaks HTTP/1.0 over a plain [`TcpStream`]: the bytes
//!   are exactly what the device sent (a chunked body stays chunked).
//! * [`https_get`] goes through WinHTTP (system Schannel, no TLS crate).
//!   WinHTTP hands over the headers (`WINHTTP_QUERY_RAW_HEADERS_CRLF`, as
//!   UTF-16, narrowed back to bytes: code units above 0xFF become `?`)
//!   and the body already de-chunked, so `Transfer-Encoding` header lines
//!   are left out of the raw shape to keep it parseable the same way.
//!
//! The request is fixed: `GET`, the given path (validated: starts with
//! `/`, printable ASCII without spaces, ≤ 512 bytes), `Host`,
//! `User-Agent: LanRing/<version>`, `Accept: text/html`, no cookies, no
//! credentials, no redirects followed.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

/// The `User-Agent` sent with every request.
pub const USER_AGENT: &str = concat!("LanRing/", env!("CARGO_PKG_VERSION"));

/// The longest request path accepted.
pub const MAX_PATH_LEN: usize = 512;

/// Checks a request path: starts with `/`, ≤ [`MAX_PATH_LEN`] bytes,
/// printable ASCII only (no spaces, CR or LF, so the request line cannot
/// be split or extended).
pub fn validate_path(path: &str) -> io::Result<()> {
    let ok = path.starts_with('/')
        && path.len() <= MAX_PATH_LEN
        && path.bytes().all(|b| b.is_ascii_graphic());
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP request path",
        ))
    }
}

/// The `Host` header value: `ip`, or `ip:port` unless the port is the
/// scheme's default.
pub fn host_header(ip: Ipv4Addr, port: u16, tls: bool) -> String {
    let default = if tls { 443 } else { 80 };
    if port == default {
        ip.to_string()
    } else {
        format!("{ip}:{port}")
    }
}

/// The exact HTTP/1.0 request [`http_get`] sends.
pub fn request_bytes(ip: Ipv4Addr, port: u16, path: &str) -> Vec<u8> {
    format!(
        "GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
        host = host_header(ip, port, false),
    )
    .into_bytes()
}

/// GET `http://ip:port/path` with HTTP/1.0: connect within
/// `connect_timeout`, then read until the peer closes, `cap` bytes are in,
/// or `total` (counted from the start, connect included) has passed.
///
/// Returns the raw response (see the module docs). When the deadline
/// passes after some bytes arrived, those bytes are returned (enough for
/// a status line and often a title); with nothing received it is
/// `TimedOut`.
pub fn http_get(
    ip: Ipv4Addr,
    port: u16,
    path: &str,
    connect_timeout: Duration,
    total: Duration,
    cap: usize,
) -> io::Result<Vec<u8>> {
    validate_path(path)?;
    let start = Instant::now();
    let deadline = start + total;
    let addr = SocketAddrV4::new(ip, port).into();
    let mut stream = TcpStream::connect_timeout(&addr, connect_timeout.min(total).max(MIN_WAIT))?;
    let remaining = |now: Instant| deadline.saturating_duration_since(now);
    stream.set_write_timeout(Some(remaining(Instant::now()).max(MIN_WAIT)))?;
    stream.write_all(&request_bytes(ip, port, path))?;
    let mut out = Vec::with_capacity(cap.min(16 * 1024));
    let mut buf = [0u8; 8 * 1024];
    while out.len() < cap {
        let left = remaining(Instant::now());
        if left.is_zero() {
            break;
        }
        stream.set_read_timeout(Some(left.max(MIN_WAIT)))?;
        let want = (cap - out.len()).min(buf.len());
        let Some(chunk) = buf.get_mut(..want) else {
            break;
        };
        match stream.read(chunk) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(chunk.get(..n).unwrap_or_default()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if is_timeout(&e) => break,
            Err(e) => {
                if out.is_empty() {
                    return Err(e);
                }
                break;
            }
        }
    }
    if out.is_empty() && Instant::now() >= deadline {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "no HTTP response"));
    }
    Ok(out)
}

/// The smallest timeout handed to the socket (a zero duration would mean
/// "no timeout" or an error).
const MIN_WAIT: Duration = Duration::from_millis(1);

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

/// `WINHTTP_FLAG_SECURE_PROTOCOL_TLS1` (TLS 1.0).
pub const TLS1_0: u32 = 0x0080;
/// `WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1`.
pub const TLS1_1: u32 = 0x0200;
/// `WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2`.
pub const TLS1_2: u32 = 0x0800;
/// `WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3`.
pub const TLS1_3: u32 = 0x2000;

/// The TLS versions [`https_get`] offers, in the order it tries them:
/// everything from TLS 1.0 to 1.3 first (WinHTTP's default leaves 1.0
/// and 1.1 out), then TLS 1.2 alone (a server that fails a 1.3-capable
/// ClientHello), then 1.0 and 1.1 alone. A step is taken only after a
/// secure-channel failure. Schannel still has the last word: a version
/// or cipher it disables system-wide stays off.
pub const PROTOCOL_LADDER: [u32; 3] = [TLS1_0 | TLS1_1 | TLS1_2 | TLS1_3, TLS1_2, TLS1_0 | TLS1_1];

/// The most WinHTTP attempts one [`https_get`] makes.
pub const MAX_ATTEMPTS: usize = 5;

/// `ERROR_WINHTTP_SECURE_FAILURE`: the TLS handshake or the certificate
/// check failed.
pub const ERROR_SECURE_FAILURE: u32 = 12175;
/// `ERROR_WINHTTP_INVALID_SERVER_RESPONSE`: the response did not parse.
pub const ERROR_INVALID_SERVER_RESPONSE: u32 = 12152;
/// `ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED`: the server asked for a
/// client certificate.
pub const ERROR_CLIENT_AUTH_CERT_NEEDED: u32 = 12044;

/// `WINHTTP_CALLBACK_STATUS_FLAG_SECURITY_CHANNEL_ERROR`: the handshake
/// itself failed (no common version or cipher, or a broken peer).
pub const FLAG_CHANNEL_ERROR: u32 = 0x8000_0000;

/// One WinHTTP attempt of [`https_get_traced`] (for measurements).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TlsAttempt {
    /// The `TLS1_*` bits offered.
    pub protocols: u32,
    /// The request line said `HTTP/1.0` (the retry after 12152).
    pub http10: bool,
    /// Sent with "no client certificate" (the retry after 12044).
    pub no_client_cert: bool,
    /// The WinHTTP error; `None` = a response arrived.
    pub error: Option<u32>,
    /// `WINHTTP_CALLBACK_STATUS_FLAG_*` bits of a secure failure (0 when
    /// none was reported): 0x8000_0000 channel error, 0x08 invalid CA,
    /// 0x10 CN, 0x20 date, 0x40 wrong usage, 0x02 invalid certificate,
    /// 0x01 / 0x04 revocation.
    pub secure_flags: u32,
    /// How long the attempt took.
    pub ms: u32,
}

/// What to try after a failed attempt (pure, unit-tested): `None` = give
/// up. `ladder` is the index into [`PROTOCOL_LADDER`] of the attempt that
/// failed.
pub fn next_attempt(failed: &TlsAttempt, ladder: usize) -> Option<(TlsAttempt, usize)> {
    let mut next = TlsAttempt {
        error: None,
        secure_flags: 0,
        ms: 0,
        ..*failed
    };
    match failed.error? {
        ERROR_CLIENT_AUTH_CERT_NEEDED if !failed.no_client_cert => next.no_client_cert = true,
        ERROR_INVALID_SERVER_RESPONSE if !failed.http10 => next.http10 = true,
        // A certificate problem that the ignore flags do not cover will
        // not go away with another TLS version: only a channel error (or
        // a failure without flags) steps down the ladder.
        ERROR_SECURE_FAILURE
            if failed.secure_flags == 0 || failed.secure_flags & FLAG_CHANNEL_ERROR != 0 =>
        {
            let l = ladder + 1;
            next.protocols = *PROTOCOL_LADDER.get(l)?;
            return Some((next, l));
        }
        _ => return None,
    }
    Some((next, ladder))
}

/// GET `https://ip:port/path` through WinHTTP (SPEC.md §1.2): no proxy;
/// cookies, redirects, authentication and keep-alive disabled; autologon
/// policy HIGH (never send Windows credentials); unknown CA, wrong CN,
/// expired and wrong-usage certificates accepted (LAN devices are
/// self-signed; only a title is read and nothing is sent); timeouts
/// resolve 400 ms, connect `connect_timeout`, send and receive `min(total,
/// 1 s)`, one connect attempt, response headers within `total`; reading
/// stops at `cap` bytes.
///
/// Old and odd LAN devices (M4, `crates/win/README.md`): TLS 1.0 to 1.3
/// are offered (WinHTTP's default leaves 1.0 and 1.1 out), and within
/// `total` a failed attempt is retried at most [`MAX_ATTEMPTS`] times in
/// all ([`next_attempt`]): with "no client certificate" after 12044,
/// as `HTTP/1.0` after 12152, and down [`PROTOCOL_LADDER`] after a
/// secure-channel failure (12175).
///
/// `total` is a hard deadline: WinHTTP runs synchronously on a short-lived
/// worker thread, and the call returns at `total` with what has arrived
/// (the head and part of the body), or `TimedOut` when nothing has. A
/// worker still blocked inside WinHTTP then finishes on its own a few
/// seconds later (WinHTTP's per-phase timeouts) and closes its handles.
///
/// Returns the raw response (see the module docs for the shape).
pub fn https_get(
    ip: Ipv4Addr,
    port: u16,
    path: &str,
    connect_timeout: Duration,
    total: Duration,
    cap: usize,
) -> io::Result<Vec<u8>> {
    https_get_traced(ip, port, path, connect_timeout, total, cap).0
}

/// [`https_get`] plus the attempts it made (measurements: which retry
/// helped, which errors and secure-failure flags devices gave). Attempts
/// a worker was still making at the deadline are missing.
pub fn https_get_traced(
    ip: Ipv4Addr,
    port: u16,
    path: &str,
    connect_timeout: Duration,
    total: Duration,
    cap: usize,
) -> (io::Result<Vec<u8>>, Vec<TlsAttempt>) {
    let first = TlsAttempt {
        protocols: PROTOCOL_LADDER[0],
        ..TlsAttempt::default()
    };
    https_get_measure(ip, port, path, connect_timeout, total, cap, first, true)
}

/// [`https_get_traced`] starting from `first` (its `protocols`; 0 = do
/// not set `WINHTTP_OPTION_SECURE_PROTOCOLS`, WinHTTP's default, as in
/// M2), with or without the retries. For measurements only
/// (`examples/net_probe.rs https-titles`).
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn https_get_measure(
    ip: Ipv4Addr,
    port: u16,
    path: &str,
    connect_timeout: Duration,
    total: Duration,
    cap: usize,
    first: TlsAttempt,
    retry: bool,
) -> (io::Result<Vec<u8>>, Vec<TlsAttempt>) {
    if let Err(e) = validate_path(path) {
        return (Err(e), Vec::new());
    }
    #[cfg(windows)]
    return imp::winhttp_get(
        ip,
        port,
        path,
        Some((first, retry)),
        connect_timeout,
        total,
        cap,
    );
    #[cfg(not(windows))]
    {
        let _ = (ip, port, connect_timeout, total, cap, first, retry);
        (Err(crate::wsa::unsupported()), Vec::new())
    }
}

/// [`https_get`] with the TLS layer optional: `tls = false` sends the
/// same WinHTTP request over plain HTTP (tests and firewall
/// measurements use it against a loopback listener; no retries).
pub fn winhttp_get(
    ip: Ipv4Addr,
    port: u16,
    path: &str,
    tls: bool,
    connect_timeout: Duration,
    total: Duration,
    cap: usize,
) -> io::Result<Vec<u8>> {
    validate_path(path)?;
    #[cfg(windows)]
    return imp::winhttp_get(
        ip,
        port,
        path,
        tls.then_some((
            TlsAttempt {
                protocols: PROTOCOL_LADDER[0],
                ..TlsAttempt::default()
            },
            false,
        )),
        connect_timeout,
        total,
        cap,
    )
    .0;
    #[cfg(not(windows))]
    {
        let _ = (ip, port, tls, connect_timeout, total, cap);
        Err(crate::wsa::unsupported())
    }
}

/// Narrows WinHTTP's UTF-16 raw headers to bytes (code units above 0xFF
/// become `?`), drops `Transfer-Encoding` lines (WinHTTP already decoded
/// the body) and makes sure the block ends with an empty line.
pub fn narrow_headers(wide: &[u16]) -> Vec<u8> {
    let text: Vec<u8> = wide
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| u8::try_from(c).unwrap_or(b'?'))
        .collect();
    let mut out = Vec::with_capacity(text.len() + 4);
    for line in text.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with(b"transfer-encoding:") {
            continue;
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::io;
    use std::net::Ipv4Addr;
    use std::ptr;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Networking::WinHttp as wh;

    use super::{MAX_ATTEMPTS, TLS1_3, TlsAttempt, USER_AGENT, narrow_headers, next_attempt};
    use crate::sys::wide_z;

    /// Upper bound for the raw header block (UTF-16 code units).
    const MAX_HEADER_UNITS: u32 = 32 * 1024;

    /// A WinHTTP handle, closed on drop.
    struct Handle(*mut c_void);

    impl Handle {
        fn new(h: *mut c_void) -> io::Result<Handle> {
            if h.is_null() {
                Err(io::Error::last_os_error())
            } else {
                Ok(Handle(h))
            }
        }
    }

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: a valid WinHTTP handle owned by this guard, closed
            // once. Child handles are dropped first (declaration order in
            // `winhttp_get` is reversed on drop).
            unsafe { wh::WinHttpCloseHandle(self.0) };
        }
    }

    fn ok(b: windows_sys::core::BOOL) -> io::Result<()> {
        if b == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn set_dword(h: &Handle, option: u32, value: u32) -> io::Result<()> {
        // SAFETY: a valid handle; the buffer is one readable DWORD.
        ok(unsafe {
            wh::WinHttpSetOption(
                h.0,
                option,
                (&value as *const u32).cast(),
                std::mem::size_of::<u32>() as u32,
            )
        })
    }

    fn ms(d: Duration) -> i32 {
        d.as_millis().clamp(1, i32::MAX as u128) as i32
    }

    /// The output a worker shares with the waiting caller.
    struct Shared {
        /// The raw response so far (headers, then body bytes).
        out: Vec<u8>,
        /// The attempts finished so far.
        attempts: Vec<TlsAttempt>,
        /// The caller stopped waiting: append nothing more, stop reading.
        abandoned: bool,
    }

    type SharedOut = Arc<Mutex<Shared>>;

    fn lock(s: &SharedOut) -> MutexGuard<'_, Shared> {
        // A poisoned buffer (cannot happen with panic=abort) is still
        // just bytes.
        s.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs the synchronous WinHTTP exchange on a worker thread and waits
    /// for it at most until `start + total`. WinHTTP's own timeouts are
    /// per phase and, against a silent TLS peer, add up to several
    /// seconds (measured up to 5.5 s with `total` = 0.5 s); the hard
    /// deadline lives here instead. A worker that is still blocked at the
    /// deadline is abandoned: it ends on WinHTTP's next timeout and then
    /// closes its own handles, so no handle is ever shared between
    /// threads.
    /// `tls`: `None` = plain HTTP; else the first attempt's settings and
    /// whether failures are retried.
    pub(super) fn winhttp_get(
        ip: Ipv4Addr,
        port: u16,
        path: &str,
        tls: Option<(TlsAttempt, bool)>,
        connect_timeout: Duration,
        total: Duration,
        cap: usize,
    ) -> (io::Result<Vec<u8>>, Vec<TlsAttempt>) {
        let start = Instant::now();
        let deadline = start + total;
        let shared: SharedOut = Arc::new(Mutex::new(Shared {
            out: Vec::new(),
            attempts: Vec::new(),
            abandoned: false,
        }));
        let (tx, rx) = mpsc::sync_channel::<io::Result<()>>(1);
        let worker_out = shared.clone();
        let path = path.to_owned();
        let spawned = std::thread::Builder::new()
            .name("lanring-winhttp".into())
            .spawn(move || {
                let r = exchange(
                    ip,
                    port,
                    &path,
                    tls,
                    connect_timeout,
                    deadline,
                    cap,
                    &worker_out,
                );
                let _ = tx.send(r);
            });
        if let Err(e) = spawned {
            return (Err(e), Vec::new());
        }
        let outcome = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        let mut g = lock(&shared);
        g.abandoned = true;
        let out = std::mem::take(&mut g.out);
        let attempts = std::mem::take(&mut g.attempts);
        drop(g);
        let r = match outcome {
            Ok(Ok(())) => Ok(out),
            // A failure after the headers still leaves a usable head.
            Ok(Err(_)) if !out.is_empty() => Ok(out),
            Ok(Err(e)) => Err(e),
            Err(_) if !out.is_empty() => Ok(out),
            Err(RecvTimeoutError::Timeout) => {
                Err(io::Error::new(io::ErrorKind::TimedOut, "no HTTPS response"))
            }
            Err(RecvTimeoutError::Disconnected) => {
                Err(io::Error::other("WinHTTP worker ended without a result"))
            }
        };
        (r, attempts)
    }

    /// The WinHTTP exchange with its retries (see [`super::next_attempt`]);
    /// the raw response goes into `shared` as it arrives.
    #[allow(clippy::too_many_arguments)]
    fn exchange(
        ip: Ipv4Addr,
        port: u16,
        path: &str,
        tls: Option<(TlsAttempt, bool)>,
        connect_timeout: Duration,
        deadline: Instant,
        cap: usize,
        shared: &SharedOut,
    ) -> io::Result<()> {
        let (mut cfg, retry) = tls.unwrap_or_default();
        let tls = tls.is_some();
        let mut ladder = 0;
        let mut made = 0;
        loop {
            let t0 = Instant::now();
            // Declared before the handles of the attempt, so it outlives
            // them (the status callback writes into it).
            let flags = AtomicU32::new(0);
            let r = attempt(
                ip,
                port,
                path,
                tls,
                connect_timeout,
                deadline,
                cap,
                shared,
                &mut cfg,
                &flags,
            );
            made += 1;
            let done = TlsAttempt {
                error: r
                    .as_ref()
                    .err()
                    .map(|e| e.raw_os_error().map_or(0, |c| c as u32)),
                secure_flags: flags.load(Ordering::Relaxed),
                ms: t0.elapsed().as_millis().min(u128::from(u32::MAX)) as u32,
                ..cfg
            };
            {
                let mut g = lock(shared);
                if !g.abandoned {
                    g.attempts.push(done);
                }
            }
            let Err(e) = r else { return Ok(()) };
            if !tls || !retry || made >= MAX_ATTEMPTS || Instant::now() >= deadline {
                return Err(e);
            }
            match next_attempt(&done, ladder) {
                Some((next, l)) => {
                    cfg = next;
                    ladder = l;
                }
                None => return Err(e),
            }
        }
    }

    /// The status callback: records the flags of a secure failure into
    /// the `AtomicU32` whose address is the request's context value.
    unsafe extern "system" fn status_callback(
        _h: *mut c_void,
        context: usize,
        status: u32,
        info: *mut c_void,
        len: u32,
    ) {
        if status != wh::WINHTTP_CALLBACK_STATUS_SECURE_FAILURE
            || context == 0
            || info.is_null()
            || (len as usize) < std::mem::size_of::<u32>()
        {
            return;
        }
        // SAFETY: WinHTTP passes a DWORD of flags for SECURE_FAILURE
        // (`len` checked above; read unaligned to be safe). `context` is
        // the address of the `AtomicU32` that `exchange` declared before
        // the handles of this attempt, so it is alive while any callback
        // for them runs (sync mode: on this same thread).
        let (bits, slot) = unsafe {
            (
                ptr::read_unaligned(info.cast::<u32>()),
                &*(context as *const AtomicU32),
            )
        };
        slot.fetch_or(bits, Ordering::Relaxed);
    }

    /// One synchronous WinHTTP GET with the settings of `cfg` (its
    /// `protocols` lose TLS 1.3 when this Windows refuses that bit).
    #[allow(clippy::too_many_arguments)]
    fn attempt(
        ip: Ipv4Addr,
        port: u16,
        path: &str,
        tls: bool,
        connect_timeout: Duration,
        deadline: Instant,
        cap: usize,
        shared: &SharedOut,
        cfg: &mut TlsAttempt,
        flags: &AtomicU32,
    ) -> io::Result<()> {
        let total = deadline.saturating_duration_since(Instant::now());
        let agent = wide_z(USER_AGENT);
        // SAFETY: valid NUL-terminated agent string; no proxy strings
        // (null) for WINHTTP_ACCESS_TYPE_NO_PROXY; synchronous mode.
        let session = Handle::new(unsafe {
            wh::WinHttpOpen(
                agent.as_ptr(),
                wh::WINHTTP_ACCESS_TYPE_NO_PROXY,
                ptr::null(),
                ptr::null(),
                0,
            )
        })?;
        let io_timeout = ms(total.min(Duration::from_secs(1)));
        // SAFETY: a valid session handle.
        ok(unsafe {
            wh::WinHttpSetTimeouts(session.0, 400, ms(connect_timeout), io_timeout, io_timeout)
        })?;
        if tls {
            // 0 = WinHTTP's default versions (measurements only).
            if cfg.protocols != 0
                && set_dword(&session, wh::WINHTTP_OPTION_SECURE_PROTOCOLS, cfg.protocols).is_err()
            {
                // Windows before 11 refuses the TLS 1.3 bit.
                cfg.protocols &= !TLS1_3;
                set_dword(&session, wh::WINHTTP_OPTION_SECURE_PROTOCOLS, cfg.protocols)?;
            }
            // SAFETY: a valid session handle and a callback with the
            // WINHTTP_STATUS_CALLBACK signature; only secure failures
            // are reported. A failure (the invalid-callback value) only
            // costs the diagnostic flags.
            unsafe {
                wh::WinHttpSetStatusCallback(
                    session.0,
                    Some(status_callback),
                    wh::WINHTTP_CALLBACK_FLAG_SECURE_FAILURE,
                    0,
                );
            }
        }
        let host = wide_z(&ip.to_string());
        // SAFETY: valid session handle and NUL-terminated host name.
        let connect =
            Handle::new(unsafe { wh::WinHttpConnect(session.0, host.as_ptr(), port, 0) })?;
        let verb = wide_z("GET");
        let object = wide_z(path);
        let version = wide_z("HTTP/1.0");
        let open_flags = if tls { wh::WINHTTP_FLAG_SECURE } else { 0 };
        // SAFETY: valid connect handle and NUL-terminated strings; the
        // version is null (HTTP/1.1) or "HTTP/1.0"; null referrer and
        // accept types.
        let request = Handle::new(unsafe {
            wh::WinHttpOpenRequest(
                connect.0,
                verb.as_ptr(),
                object.as_ptr(),
                if cfg.http10 {
                    version.as_ptr()
                } else {
                    ptr::null()
                },
                ptr::null(),
                ptr::null(),
                open_flags,
            )
        })?;
        set_dword(
            &request,
            wh::WINHTTP_OPTION_DISABLE_FEATURE,
            wh::WINHTTP_DISABLE_COOKIES
                | wh::WINHTTP_DISABLE_REDIRECTS
                | wh::WINHTTP_DISABLE_AUTHENTICATION
                | wh::WINHTTP_DISABLE_KEEP_ALIVE,
        )?;
        set_dword(
            &request,
            wh::WINHTTP_OPTION_AUTOLOGON_POLICY,
            wh::WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH,
        )?;
        if tls {
            set_dword(
                &request,
                wh::WINHTTP_OPTION_SECURITY_FLAGS,
                wh::SECURITY_FLAG_IGNORE_UNKNOWN_CA
                    | wh::SECURITY_FLAG_IGNORE_CERT_CN_INVALID
                    | wh::SECURITY_FLAG_IGNORE_CERT_DATE_INVALID
                    | wh::SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE,
            )?;
            if cfg.no_client_cert {
                // SAFETY: a valid request handle;
                // WINHTTP_NO_CLIENT_CERT_CONTEXT is a null pointer with
                // length 0.
                ok(unsafe {
                    wh::WinHttpSetOption(
                        request.0,
                        wh::WINHTTP_OPTION_CLIENT_CERT_CONTEXT,
                        ptr::null(),
                        0,
                    )
                })?;
            }
        }
        // Bound the whole exchange: one connect attempt (WinHTTP's default
        // is 5, each with its own connect/TLS timeouts) and the response
        // headers within what is left of `total` (default 90 s).
        set_dword(&request, wh::WINHTTP_OPTION_CONNECT_RETRIES, 1)?;
        set_dword(
            &request,
            wh::WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT,
            ms(deadline.saturating_duration_since(Instant::now())) as u32,
        )?;
        // WinHTTP builds the Host header from the IP literal and port
        // (the same value as `host_header`); only Accept is added.
        let headers = wide_z("Accept: text/html\r\n");
        // SAFETY: valid request handle; the header string is
        // NUL-terminated (length -1 = up to the NUL); no body. The context
        // value is the address of `flags`, which outlives the handles
        // (see `status_callback`).
        ok(unsafe {
            wh::WinHttpSendRequest(
                request.0,
                headers.as_ptr(),
                u32::MAX,
                ptr::null(),
                0,
                0,
                flags as *const AtomicU32 as usize,
            )
        })?;
        // SAFETY: valid request handle; reserved pointer null.
        ok(unsafe { wh::WinHttpReceiveResponse(request.0, ptr::null_mut()) })?;

        let mut head = raw_headers(&request)?;
        head.truncate(cap);
        let mut len = head.len();
        {
            let mut g = lock(shared);
            if g.abandoned {
                return Ok(());
            }
            g.out = head;
        }
        let mut buf = vec![0u8; 8 * 1024];
        while len < cap && Instant::now() < deadline {
            let want = (cap - len).min(buf.len()) as u32;
            let mut got = 0u32;
            // SAFETY: valid request handle; `buf` has at least `want`
            // writable bytes; `got` is writable.
            let r = ok(unsafe {
                wh::WinHttpReadData(request.0, buf.as_mut_ptr().cast(), want, &mut got)
            });
            match r {
                Ok(()) if got == 0 => break,
                Ok(()) => {
                    let mut g = lock(shared);
                    if g.abandoned {
                        break;
                    }
                    g.out
                        .extend_from_slice(buf.get(..got as usize).unwrap_or_default());
                    len = g.out.len();
                }
                // A timeout or reset mid-body still leaves a usable head.
                Err(_) => break,
            }
        }
        Ok(())
    }

    /// `WINHTTP_QUERY_RAW_HEADERS_CRLF` as bytes (see `narrow_headers`).
    fn raw_headers(request: &Handle) -> io::Result<Vec<u8>> {
        let mut len_bytes = 0u32;
        // SAFETY: a size query: null buffer, `len_bytes` receives the
        // needed size; fails with ERROR_INSUFFICIENT_BUFFER as expected.
        unsafe {
            wh::WinHttpQueryHeaders(
                request.0,
                wh::WINHTTP_QUERY_RAW_HEADERS_CRLF,
                ptr::null(),
                ptr::null_mut(),
                &mut len_bytes,
                ptr::null_mut(),
            )
        };
        let units = (len_bytes / 2 + 1).min(MAX_HEADER_UNITS);
        let mut wide = vec![0u16; units as usize];
        let mut len = units * 2;
        // SAFETY: `wide` has `len` writable bytes.
        ok(unsafe {
            wh::WinHttpQueryHeaders(
                request.0,
                wh::WINHTTP_QUERY_RAW_HEADERS_CRLF,
                ptr::null(),
                wide.as_mut_ptr().cast(),
                &mut len,
                ptr::null_mut(),
            )
        })?;
        let n = ((len / 2) as usize).min(wide.len());
        Ok(narrow_headers(wide.get(..n).unwrap_or_default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_validated() {
        assert!(validate_path("/").is_ok());
        assert!(validate_path("/index.html?a=1&b=%20").is_ok());
        assert!(validate_path("").is_err());
        assert!(validate_path("index.html").is_err());
        assert!(validate_path("/a b").is_err());
        assert!(validate_path("/a\r\nX-Evil: 1").is_err());
        assert!(validate_path("/\u{e9}").is_err());
        assert!(validate_path(&format!("/{}", "a".repeat(MAX_PATH_LEN))).is_err());
        assert!(validate_path(&format!("/{}", "a".repeat(MAX_PATH_LEN - 1))).is_ok());
    }

    #[test]
    fn request_is_fixed_http10() {
        let ip = Ipv4Addr::new(192, 0, 2, 10);
        let r = String::from_utf8(request_bytes(ip, 80, "/")).unwrap();
        assert_eq!(
            r,
            format!(
                "GET / HTTP/1.0\r\nHost: 192.0.2.10\r\nUser-Agent: LanRing/{}\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
                env!("CARGO_PKG_VERSION")
            )
        );
        let r = String::from_utf8(request_bytes(ip, 8080, "/x")).unwrap();
        assert!(r.starts_with("GET /x HTTP/1.0\r\nHost: 192.0.2.10:8080\r\n"));
        assert_eq!(host_header(ip, 443, true), "192.0.2.10");
        assert_eq!(host_header(ip, 8443, true), "192.0.2.10:8443");
        assert_eq!(host_header(ip, 80, true), "192.0.2.10:80");
    }

    #[test]
    fn narrowed_headers_have_the_raw_shape() {
        let wide: Vec<u16> = "HTTP/1.1 200 OK\r\nServer: x\u{0442}\r\nTransfer-Encoding: chunked\r\nContent-Type: text/html\r\n\r\n\0junk"
            .encode_utf16()
            .collect();
        assert_eq!(
            narrow_headers(&wide),
            b"HTTP/1.1 200 OK\r\nServer: x?\r\nContent-Type: text/html\r\n\r\n".to_vec()
        );
        assert_eq!(narrow_headers(&[]), b"\r\n".to_vec());
    }

    #[test]
    fn retries_follow_the_error() {
        let first = TlsAttempt {
            protocols: PROTOCOL_LADDER[0],
            ..TlsAttempt::default()
        };
        let failed = |error, secure_flags| TlsAttempt {
            error: Some(error),
            secure_flags,
            ..first
        };
        // A response: nothing to retry.
        assert_eq!(next_attempt(&first, 0), None);
        // A client certificate request: once without one.
        let (n, l) = next_attempt(&failed(ERROR_CLIENT_AUTH_CERT_NEEDED, 0), 0).unwrap();
        assert!(n.no_client_cert && !n.http10 && l == 0);
        assert_eq!((n.error, n.secure_flags), (None, 0));
        assert_eq!(
            next_attempt(
                &TlsAttempt {
                    no_client_cert: true,
                    ..failed(ERROR_CLIENT_AUTH_CERT_NEEDED, 0)
                },
                0
            ),
            None
        );
        // A response WinHTTP cannot parse: once as HTTP/1.0.
        let (n, _) = next_attempt(&failed(ERROR_INVALID_SERVER_RESPONSE, 0), 0).unwrap();
        assert!(n.http10);
        assert_eq!(
            next_attempt(
                &TlsAttempt {
                    http10: true,
                    ..failed(ERROR_INVALID_SERVER_RESPONSE, 0)
                },
                0
            ),
            None
        );
        // A channel error walks the protocol ladder, then gives up.
        let mut a = failed(ERROR_SECURE_FAILURE, FLAG_CHANNEL_ERROR);
        let mut l = 0;
        let mut seen = vec![a.protocols];
        while let Some((n, nl)) = next_attempt(&a, l) {
            seen.push(n.protocols);
            a = TlsAttempt {
                error: Some(ERROR_SECURE_FAILURE),
                secure_flags: FLAG_CHANNEL_ERROR,
                ..n
            };
            l = nl;
        }
        assert_eq!(seen, PROTOCOL_LADDER.to_vec());
        // A certificate problem the ignore flags do not cover (invalid
        // certificate, revoked) is final; so are other errors.
        assert_eq!(next_attempt(&failed(ERROR_SECURE_FAILURE, 0x02), 0), None);
        assert_eq!(next_attempt(&failed(ERROR_SECURE_FAILURE, 0x04), 0), None);
        assert_eq!(next_attempt(&failed(12002, 0), 0), None);
        assert!(next_attempt(&failed(ERROR_SECURE_FAILURE, 0), 0).is_some());
        // The ladder: everything, 1.2 alone, then 1.0 and 1.1; never SSL.
        assert_eq!(PROTOCOL_LADDER[0], TLS1_0 | TLS1_1 | TLS1_2 | TLS1_3);
        assert!(
            PROTOCOL_LADDER
                .iter()
                .all(|p| p & !(TLS1_0 | TLS1_1 | TLS1_2 | TLS1_3) == 0)
        );
        // Every path stays within MAX_ATTEMPTS: 1 + cert + 1.0 + 2 steps.
        assert!(MAX_ATTEMPTS > PROTOCOL_LADDER.len());
    }

    /// Fuzz-lite (M5 audit): WinHTTP's header block comes from the
    /// device, so `narrow_headers` must take any UTF-16 without panicking
    /// and always give the raw shape `lanring-core` parses: non-empty
    /// CRLF lines (a bare CR inside a line is passed on, as `http_get`
    /// passes on whatever a device sends), no `Transfer-Encoding`, one
    /// empty line at the end, bounded by the input.
    #[test]
    fn narrowed_headers_survive_garbage() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            // SplitMix64, as in core's robustness tests.
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        let alphabet: Vec<u16> = "HTTP/1.1 200 OK\r\n:Transfer-Encoding chunked\0\u{0442}\u{FFFF}"
            .encode_utf16()
            .chain([0xD800, 0xDC00, 0x0100, 0x00FF])
            .collect();
        for _ in 0..20_000 {
            let len = (next() % 300) as usize;
            let wide: Vec<u16> = (0..len)
                .map(|_| {
                    let r = next();
                    if r % 4 == 0 {
                        r as u16
                    } else {
                        alphabet[(r >> 8) as usize % alphabet.len()]
                    }
                })
                .collect();
            let out = narrow_headers(&wide);
            assert!(out.len() <= wide.len() * 3 + 2);
            assert!(out.ends_with(b"\r\n"));
            let body = out.strip_suffix(b"\r\n").unwrap_or_default();
            for line in body.split(|&b| b == b'\n') {
                if line.is_empty() {
                    continue;
                }
                let text = line.strip_suffix(b"\r").expect("CRLF line");
                assert!(!text.is_empty(), "{out:?}");
                assert!(!text.to_ascii_lowercase().starts_with(b"transfer-encoding:"));
            }
            assert!(body.is_empty() || body.ends_with(b"\r\n"));
        }
    }

    #[test]
    fn invalid_path_fails_before_any_io() {
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let d = Duration::from_millis(1);
        assert_eq!(
            http_get(ip, 80, "no-slash", d, d, 10).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            https_get(ip, 443, "/a b", d, d, 10).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
