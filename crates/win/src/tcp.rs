//! Non-blocking TCP connect probes (SPEC.md §1.2 `tcp`).
//!
//! [`TcpProber`] runs one thread that keeps up to `max_sockets` (≤ 256)
//! connects in flight. Per target: a fresh socket →
//! `SIO_TCP_INITIAL_RTO { Rtt, MaxSynRetransmissions: NO_SYN_RETRANSMISSIONS }`
//! (so a RST ends the connect at once instead of after Windows' SYN
//! retries; a failure is noted once in [`TcpProber::rto_ioctl_supported`]
//! and the ioctl is not tried again) → `FIONBIO` → `SO_LINGER {1, 0}`
//! (close = RST, no `TIME_WAIT`) → `TCP_FAIL_CONNECT_ON_ICMP_ERROR` →
//! `connect`. The thread `select`s for write and except over an
//! [`FdSet<256>`](crate::wsa::FdSet) and classifies via `SO_ERROR`
//! ([`PortState`]). No `WSAPoll` (it reported failed connects wrongly
//! before Windows 10 2004).
//!
//! Every probe yields exactly one [`TcpResult`], unless it is dropped by
//! [`TcpProber::cancel_all`] or the prober is dropped first.

use std::io;
use std::net::Ipv4Addr;

use crate::wsa::ReplySink;

/// The outcome of one connect probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PortState {
    /// The handshake completed (SYN-ACK).
    Open,
    /// The host answered with a RST (`WSAECONNREFUSED`): port closed,
    /// host alive.
    Closed,
    /// An ICMP unreachable or no route (`WSAEHOSTUNREACH`,
    /// `WSAENETUNREACH`, `WSAEHOSTDOWN`).
    Unreachable,
    /// No answer before the deadline (or the stack's own `WSAETIMEDOUT`).
    Filtered,
    /// Any other Winsock error, raw (`WSAENOBUFS` when out of ports …).
    Error(i32),
}

impl PortState {
    /// Maps a connect error (`SO_ERROR`, or `connect`'s own) to a state.
    pub fn from_connect_error(code: i32) -> PortState {
        use crate::wsa::{
            WSAECONNREFUSED, WSAEHOSTDOWN, WSAEHOSTUNREACH, WSAENETUNREACH, WSAETIMEDOUT,
        };
        match code {
            0 => PortState::Open,
            WSAECONNREFUSED => PortState::Closed,
            WSAEHOSTUNREACH | WSAENETUNREACH | WSAEHOSTDOWN => PortState::Unreachable,
            WSAETIMEDOUT => PortState::Filtered,
            c => PortState::Error(c),
        }
    }

    /// Whether the state proves the host is alive (it answered).
    pub fn host_alive(self) -> bool {
        matches!(self, PortState::Open | PortState::Closed)
    }
}

/// The result of one probe.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TcpResult {
    /// The probed address.
    pub ip: Ipv4Addr,
    /// The probed port.
    pub port: u16,
    /// The caller's token from [`TcpProber::probe`].
    pub token: u64,
    /// The outcome.
    pub state: PortState,
    /// Milliseconds from `connect` to the outcome (for `Filtered`: the
    /// timeout).
    pub rtt_ms: f32,
}

/// How the prober uses `SIO_TCP_INITIAL_RTO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtoMode {
    /// Do not issue the ioctl (Windows' default SYN retries; for
    /// measurements).
    Off,
    /// Issue it with this `Rtt` (milliseconds; `0` = system default,
    /// [`crate::wsa::TCP_UNSPECIFIED_RTT`] = unspecified) and no SYN
    /// retransmissions.
    NoSynRetransmissions {
        /// The `Rtt` field of `TCP_INITIAL_RTO_PARAMETERS`.
        rtt: u16,
    },
}

impl Default for RtoMode {
    /// `NoSynRetransmissions { rtt: 0 }` as in SPEC.md §1.2.
    fn default() -> Self {
        RtoMode::NoSynRetransmissions { rtt: 0 }
    }
}

/// Upper bound for one probe's timeout.
pub const MAX_TIMEOUT_MS: u32 = 30_000;

/// The TCP probe thread. See the module docs.
pub struct TcpProber {
    #[cfg(windows)]
    tx: std::sync::mpsc::Sender<imp::Msg>,
    #[cfg(windows)]
    rto: std::sync::Arc<std::sync::atomic::AtomicU8>,
    #[cfg(windows)]
    thread: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for TcpProber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpProber")
            .field("rto_ioctl_supported", &self.rto_ioctl_supported())
            .finish_non_exhaustive()
    }
}

impl TcpProber {
    /// Starts the probe thread with [`RtoMode::default`]. `max_sockets`
    /// is clamped to 1..=256; further probes queue.
    pub fn new(max_sockets: usize, replies: impl ReplySink<TcpResult>) -> io::Result<Self> {
        Self::with_rto(max_sockets, RtoMode::default(), replies)
    }

    /// Like [`TcpProber::new`] with an explicit [`RtoMode`].
    pub fn with_rto(
        max_sockets: usize,
        rto: RtoMode,
        replies: impl ReplySink<TcpResult>,
    ) -> io::Result<Self> {
        #[cfg(windows)]
        return imp::start(
            max_sockets.clamp(1, crate::wsa::FD_SET_CAPACITY),
            rto,
            Box::new(replies),
        );
        #[cfg(not(windows))]
        {
            let _ = (max_sockets, rto, replies);
            Err(crate::wsa::unsupported())
        }
    }

    /// Queues a connect probe to `ip:port` with its own deadline
    /// (`timeout_ms`, clamped to 1..=[`MAX_TIMEOUT_MS`], counted from the
    /// connect, not from queueing). Never blocks.
    pub fn probe(&self, ip: Ipv4Addr, port: u16, timeout_ms: u32, token: u64) {
        #[cfg(windows)]
        let _ = self.tx.send(imp::Msg::Probe(imp::Probe {
            ip,
            port,
            timeout_ms: timeout_ms.clamp(1, MAX_TIMEOUT_MS),
            token,
        }));
        #[cfg(not(windows))]
        let _ = (ip, port, timeout_ms, token);
    }

    /// Drops every queued and in-flight probe without results (sockets
    /// closed with linger 0). Probes queued after this call run normally.
    pub fn cancel_all(&self) {
        #[cfg(windows)]
        let _ = self.tx.send(imp::Msg::CancelAll);
    }

    /// Whether `SIO_TCP_INITIAL_RTO` worked: `None` before the first
    /// attempt (or with [`RtoMode::Off`]), then `Some(true)` or
    /// `Some(false)` (it failed once and is no longer tried).
    pub fn rto_ioctl_supported(&self) -> Option<bool> {
        #[cfg(windows)]
        return match self.rto.load(std::sync::atomic::Ordering::Relaxed) {
            imp::RTO_YES => Some(true),
            imp::RTO_NO => Some(false),
            _ => None,
        };
        #[cfg(not(windows))]
        None
    }
}

impl Drop for TcpProber {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            let _ = self.tx.send(imp::Msg::Stop);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::collections::VecDeque;
    use std::io;
    use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
    use std::time::{Duration, Instant};

    use super::{PortState, RtoMode, TcpProber, TcpResult};
    use crate::wsa::{self, FD_SET_CAPACITY, FdSet, ReplySink};

    pub(super) const RTO_UNKNOWN: u8 = 0;
    pub(super) const RTO_YES: u8 = 1;
    pub(super) const RTO_NO: u8 = 2;

    /// The longest one `select` waits, so new requests start promptly.
    const TICK: Duration = Duration::from_millis(10);
    /// How long an idle thread blocks on the channel before looking again.
    const IDLE: Duration = Duration::from_millis(500);

    pub(super) struct Probe {
        pub(super) ip: Ipv4Addr,
        pub(super) port: u16,
        pub(super) timeout_ms: u32,
        pub(super) token: u64,
    }

    pub(super) enum Msg {
        Probe(Probe),
        CancelAll,
        Stop,
    }

    struct InFlight {
        sock: TcpStream,
        probe: Probe,
        start: Instant,
        deadline: Instant,
    }

    pub(super) fn start(
        max: usize,
        rto: RtoMode,
        sink: Box<dyn ReplySink<TcpResult>>,
    ) -> io::Result<TcpProber> {
        wsa::startup()?;
        let (tx, rx) = mpsc::channel();
        let flag = Arc::new(AtomicU8::new(RTO_UNKNOWN));
        let worker = Worker {
            rx,
            sink,
            max,
            rto,
            flag: flag.clone(),
            queue: VecDeque::new(),
            flight: Vec::with_capacity(max),
        };
        let thread = std::thread::Builder::new()
            .name("lanring-tcp".into())
            .spawn(move || worker.run())?;
        Ok(TcpProber {
            tx,
            rto: flag,
            thread: Some(thread),
        })
    }

    struct Worker {
        rx: Receiver<Msg>,
        sink: Box<dyn ReplySink<TcpResult>>,
        max: usize,
        rto: RtoMode,
        flag: Arc<AtomicU8>,
        queue: VecDeque<Probe>,
        flight: Vec<InFlight>,
    }

    fn ms_since(t: Instant, now: Instant) -> f32 {
        now.saturating_duration_since(t).as_secs_f32() * 1000.0
    }

    impl Worker {
        /// Handles one message; `false` = stop.
        fn handle(&mut self, m: Msg) -> bool {
            match m {
                Msg::Probe(p) => self.queue.push_back(p),
                Msg::CancelAll => {
                    self.queue.clear();
                    self.flight.clear(); // linger 0: closed with a RST
                }
                Msg::Stop => return false,
            }
            true
        }

        fn run(mut self) {
            loop {
                // Wait for work when idle, else just drain the channel.
                if self.flight.is_empty() && self.queue.is_empty() {
                    match self.rx.recv_timeout(IDLE) {
                        Ok(m) => {
                            if !self.handle(m) {
                                return;
                            }
                        }
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => return,
                    }
                }
                loop {
                    match self.rx.try_recv() {
                        Ok(m) => {
                            if !self.handle(m) {
                                return;
                            }
                        }
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => return,
                    }
                }
                while self.flight.len() < self.max {
                    let Some(p) = self.queue.pop_front() else {
                        break;
                    };
                    if let Some(r) = self.launch(p)
                        && !self.sink.deliver(r)
                    {
                        return;
                    }
                }
                if !self.poll() {
                    return;
                }
            }
        }

        /// Opens and configures a socket and starts the connect. Returns a
        /// result at once when the probe already finished (error or an
        /// immediate connect).
        fn launch(&mut self, p: Probe) -> Option<TcpResult> {
            let start = Instant::now();
            let done = |p: &Probe, state: PortState| {
                Some(TcpResult {
                    ip: p.ip,
                    port: p.port,
                    token: p.token,
                    state,
                    rtt_ms: ms_since(start, Instant::now()),
                })
            };
            let err_state = |e: &io::Error| match e.raw_os_error() {
                Some(c) => PortState::from_connect_error(c),
                None => PortState::Error(-1),
            };
            let sock = match wsa::tcp_socket() {
                Ok(s) => s,
                Err(e) => return done(&p, err_state(&e)),
            };
            if let RtoMode::NoSynRetransmissions { rtt } = self.rto
                && self.flag.load(Ordering::Relaxed) != RTO_NO
            {
                let ok =
                    wsa::set_tcp_initial_rto(&sock, rtt, wsa::TCP_NO_SYN_RETRANSMISSIONS).is_ok();
                let _ = self.flag.compare_exchange(
                    RTO_UNKNOWN,
                    if ok { RTO_YES } else { RTO_NO },
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
            }
            if let Err(e) = wsa::set_nonblocking(&sock, true) {
                return done(&p, err_state(&e));
            }
            if let Err(e) = wsa::set_linger_zero(&sock) {
                return done(&p, err_state(&e));
            }
            // Missing before Windows 10 1903: then ICMP errors just mean
            // a Filtered result at the deadline.
            let _ = wsa::set_fail_connect_on_icmp(&sock, true);
            let start = Instant::now();
            match wsa::start_connect(&sock, SocketAddrV4::new(p.ip, p.port)) {
                Ok(true) => done(&p, PortState::Open),
                Ok(false) => {
                    let deadline = start + Duration::from_millis(u64::from(p.timeout_ms));
                    self.flight.push(InFlight {
                        sock,
                        probe: p,
                        start,
                        deadline,
                    });
                    None
                }
                Err(e) => done(&p, err_state(&e)),
            }
        }

        /// One `select` round over the in-flight sockets; reports and
        /// removes the finished ones. `false` = the receiver is gone.
        fn poll(&mut self) -> bool {
            if self.flight.is_empty() {
                return true;
            }
            let mut write = FdSet::<FD_SET_CAPACITY>::new();
            let mut except = FdSet::<FD_SET_CAPACITY>::new();
            let now = Instant::now();
            let mut wait = TICK;
            for f in &self.flight {
                write.insert(&f.sock);
                except.insert(&f.sock);
                wait = wait.min(f.deadline.saturating_duration_since(now));
            }
            let ready = wsa::select(None, Some(&mut write), Some(&mut except), wait);
            if ready.is_err() {
                // Should not happen with valid sockets; avoid spinning and
                // let the deadlines below settle everything.
                std::thread::sleep(TICK);
                write.clear();
                except.clear();
            }
            let now = Instant::now();
            let mut i = 0;
            while i < self.flight.len() {
                let Some(f) = self.flight.get(i) else { break };
                let state = if except.contains(&f.sock) {
                    Some(match wsa::so_error(&f.sock) {
                        Ok(code) if code != 0 => PortState::from_connect_error(code),
                        Ok(_) => PortState::Error(-1),
                        Err(e) => PortState::Error(e.raw_os_error().unwrap_or(-1)),
                    })
                } else if write.contains(&f.sock) {
                    Some(match wsa::so_error(&f.sock) {
                        Ok(0) => PortState::Open,
                        Ok(code) => PortState::from_connect_error(code),
                        Err(e) => PortState::Error(e.raw_os_error().unwrap_or(-1)),
                    })
                } else if now >= f.deadline {
                    Some(PortState::Filtered)
                } else {
                    None
                };
                match state {
                    Some(state) => {
                        let f = self.flight.swap_remove(i);
                        let r = TcpResult {
                            ip: f.probe.ip,
                            port: f.probe.port,
                            token: f.probe.token,
                            state,
                            rtt_ms: ms_since(f.start, now),
                        };
                        drop(f.sock);
                        if !self.sink.deliver(r) {
                            return false;
                        }
                    }
                    None => i += 1,
                }
            }
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_connect_errors() {
        assert_eq!(PortState::from_connect_error(0), PortState::Open);
        assert_eq!(PortState::from_connect_error(10061), PortState::Closed);
        assert_eq!(PortState::from_connect_error(10065), PortState::Unreachable);
        assert_eq!(PortState::from_connect_error(10051), PortState::Unreachable);
        assert_eq!(PortState::from_connect_error(10064), PortState::Unreachable);
        assert_eq!(PortState::from_connect_error(10060), PortState::Filtered);
        assert_eq!(
            PortState::from_connect_error(10055),
            PortState::Error(10055)
        );
        assert!(PortState::Closed.host_alive());
        assert!(PortState::Open.host_alive());
        assert!(!PortState::Filtered.host_alive());
        assert!(!PortState::Unreachable.host_alive());
    }

    #[test]
    fn default_rto_mode_matches_spec() {
        assert_eq!(RtoMode::default(), RtoMode::NoSynRetransmissions { rtt: 0 });
    }

    #[cfg(not(windows))]
    #[test]
    fn off_windows_unsupported() {
        let (tx, _rx) = std::sync::mpsc::channel();
        assert_eq!(
            TcpProber::new(8, tx).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
}
