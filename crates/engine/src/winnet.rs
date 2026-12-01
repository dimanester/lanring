//! The real network backend: [`WinBackend`] implements [`Backend`] over
//! the workers of `lanring-win` (SPEC.md §2.1).
//!
//! | command | worker |
//! |---|---|
//! | [`Cmd::Begin`] | (re)creates the [`Pinger`] for the source address and the [`UdpEndpoint`] (NBNS, mDNS, SSDP sockets) for the multicast interface, when they differ from the current ones; the [`TcpProber`] and the [`PtrResolver`] are created once |
//! | [`Cmd::Ping`] | `Pinger::ping` (≤ [`ICMP_IN_FLIGHT`] in flight) |
//! | [`Cmd::Neighbors`] | `neighbors::neighbors(if_index)`, synchronously (≈ 0.4 ms for 60 rows) |
//! | [`Cmd::Udp`] | `UdpEndpoint::send` on a send thread of its own (`sendto` can block for ~0.2 s) |
//! | [`Cmd::Tcp`] | `TcpProber::probe` (≤ 256 sockets) |
//! | [`Cmd::Ptr`] | `PtrResolver::query` without an interface index |
//! | [`Cmd::Http`] | a bounded pool of [`HTTP_WORKERS`] threads: `http_get`, or `https_get` (WinHTTP) for `tls` |
//! | [`Cmd::CancelAll`] | `Pinger::cancel_queued` (retired pingers too), `TcpProber::cancel_all`, `PtrResolver::cancel_all`, the HTTP queue cleared and in-flight requests' results dropped, datagrams still waiting for the UDP send thread dropped |
//!
//! Every worker delivers into one bounded inbound channel
//! (`sync_channel(`[`INBOUND_CAPACITY`]`)`) through [`ReplySink`]; a full
//! channel drops the item (the pipeline times requests out on its own),
//! and [`WinStats::dropped_replies`] counts it. [`Backend::next`] is a
//! `recv_timeout` on that channel; [`Backend::wake`] puts a wake-up marker
//! into it.
//!
//! A worker that cannot be created does not fail the backend: its
//! commands are answered at once with an error (ICMP `Other(code)`, TCP
//! `Error(code)`, PTR status 87, HTTP the error kind) and the failure is
//! reported as a [`Note`] on every [`Cmd::Begin`]
//! ([`Note::IcmpUnavailable`]); the next `Begin` tries to create a
//! missing pinger or UDP endpoint again. TCP raises
//! [`Note::RtoIoctlUnavailable`] once per scan if `SIO_TCP_INITIAL_RTO`
//! failed.
//!
//! Drop is a clean shutdown: the HTTP threads are stopped and joined
//! (each finishes its current request, bounded by its `total_ms`), the
//! datagrams still queued are dropped and the UDP send thread joined, the
//! UDP, TCP and DNS workers are dropped (they join their threads), and
//! every `Pinger` is closed (`Pinger::close` drains its pending echoes,
//! at most timeout + 1.5 s).
//!
//! The type builds everywhere, because `lanring-win` has a portable
//! surface; off Windows every worker reports `Unsupported`, so a scan
//! finds nothing and [`Backend::adapters`] fails.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use lanring_win::dns::PtrResolver;
use lanring_win::icmp::Pinger;
use lanring_win::tcp::TcpProber;
use lanring_win::udp::UdpEndpoint;
use lanring_win::wsa::ReplySink;

use crate::backend::{
    Adapter, Backend, Cmd, EchoReply, EchoStatus, HttpReply, PtrResult, Reply, TcpResult, TcpState,
    UdpKind, UdpReply,
};
use crate::scan::{ExcludeList, Note};

/// Capacity of the inbound channel (SPEC.md §2.4).
pub const INBOUND_CAPACITY: usize = 4096;
/// Echoes in flight at once (the pipeline caps itself at 1024 too).
pub const ICMP_IN_FLIGHT: usize = 1024;
/// TCP connects in flight at once.
pub const TCP_SOCKETS: usize = 256;
/// HTTP worker threads: 8 titles + 4 SSDP descriptions at once.
pub const HTTP_WORKERS: usize = 12;
/// The most bytes one HTTP request may read, whatever the command says.
const HTTP_CAP_MAX: usize = 256 * 1024;
/// The longest HTTP deadline accepted.
const HTTP_TOTAL_MAX_MS: u32 = 30_000;
/// The UDP sockets every endpoint has.
const UDP_KINDS: [UdpKind; 3] = [UdpKind::Nbns, UdpKind::Mdns, UdpKind::Ssdp];
/// `ERROR_INVALID_PARAMETER`: the status of a PTR query that could not be
/// started.
const PTR_START_FAILED: i32 = 87;
/// `WSAENOBUFS`-like code for a TCP probe without a prober.
const TCP_NO_PROBER: i32 = 10055;

/// What goes through the inbound channel.
enum Inbound {
    Reply(Reply),
    Wake,
}

/// The workers' end of the inbound channel.
#[derive(Clone)]
struct Inbox {
    tx: SyncSender<Inbound>,
    dropped: Arc<AtomicU64>,
}

impl Inbox {
    /// Delivers one reply; `false` only when the receiver is gone.
    fn push(&self, r: Reply) -> bool {
        match self.tx.try_send(Inbound::Reply(r)) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(TrySendError::Disconnected(_)) => false,
        }
    }
}

impl ReplySink<EchoReply> for Inbox {
    fn deliver(&self, item: EchoReply) -> bool {
        self.push(Reply::Echo(item))
    }
}

impl ReplySink<TcpResult> for Inbox {
    fn deliver(&self, item: TcpResult) -> bool {
        self.push(Reply::Tcp(item))
    }
}

impl ReplySink<PtrResult> for Inbox {
    fn deliver(&self, item: PtrResult) -> bool {
        self.push(Reply::Ptr(item))
    }
}

impl ReplySink<UdpReply> for Inbox {
    fn deliver(&self, item: UdpReply) -> bool {
        self.push(Reply::Udp(item))
    }
}

/// Counters for measurements and diagnostics ([`WinBackend::stats`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WinStats {
    /// Replies dropped because the inbound channel was full.
    pub dropped_replies: u64,
    /// Neighbor table snapshots taken.
    pub neighbor_calls: u64,
    /// Their total duration in microseconds.
    pub neighbor_us_total: u64,
    /// The longest one.
    pub neighbor_us_max: u64,
    /// The most rows one snapshot had.
    pub neighbor_rows_max: usize,
    /// UDP sends that failed (or had no socket).
    pub udp_send_errors: u64,
    /// The longest single `sendto` in microseconds: (unicast, multicast).
    /// Runs on the UDP send thread, never on the orchestrator.
    pub udp_send_us_max: (u64, u64),
    /// HTTP results by `http:` / `https:` and outcome (`ok`, or the
    /// `io::ErrorKind` with the raw OS / WinHTTP error code when there is
    /// one), e.g. `https:TimedOut` or `https:Uncategorized/12175`; results
    /// dropped by a cancel included.
    pub http_outcomes: BTreeMap<String, u32>,
    /// `DnsQueryEx` refused an interface index (see `lanring-win::dns`).
    pub ptr_index_refused: bool,
    /// Echoes not answered yet (queued or in flight).
    pub icmp_outstanding: usize,
    /// Commands refused because they addressed a host of the exclude list
    /// given to [`WinBackend::set_exclude`] (0 unless the pipeline's own
    /// guard failed).
    pub blocked: u64,
    /// The longest [`Backend::submit`] per command kind, in microseconds
    /// (the orchestrator thread is blocked that long).
    pub submit_us_max: BTreeMap<&'static str, u64>,
    /// How far past its deadline a [`Backend::next`] that timed out
    /// returned at most, in microseconds (Windows' timer granularity).
    pub next_late_us_max: u64,
}

/// The parameters the ICMP and UDP workers were created for.
type WorkerKey = (Option<Ipv4Addr>, Option<Ipv4Addr>);

/// The workers; created on [`Cmd::Begin`] (or the first command).
#[derive(Default)]
struct Workers {
    key: Option<WorkerKey>,
    pinger: Option<Pinger>,
    /// The `IcmpCreateFile` error when there is no pinger.
    icmp_error: u32,
    /// Pingers of earlier `Begin`s still draining; closed when idle and on
    /// drop.
    retired: Vec<Pinger>,
    udp: Option<Arc<UdpEndpoint>>,
    tcp: Option<TcpProber>,
    tcp_tried: bool,
    tcp_error: i32,
    ptr: Option<PtrResolver>,
    ptr_tried: bool,
}

/// One queued datagram (sent from the UDP send thread).
struct UdpJob {
    ep: Arc<UdpEndpoint>,
    kind: UdpKind,
    to: SocketAddrV4,
    payload: Vec<u8>,
    /// The UDP epoch when queued: `CancelAll` and drop move the epoch on,
    /// and the send thread drops datagrams of an older one unsent.
    epoch: u64,
}

/// One queued HTTP request.
struct HttpJob {
    ip: Ipv4Addr,
    port: u16,
    tls: bool,
    path: String,
    connect_ms: u32,
    total_ms: u32,
    cap: usize,
    token: u64,
    epoch: u64,
}

#[derive(Default)]
struct PoolState {
    queue: VecDeque<HttpJob>,
    /// Bumped by `CancelAll`: results of older jobs are dropped.
    epoch: u64,
    stop: bool,
    idle: usize,
    threads: usize,
    outcomes: BTreeMap<String, u32>,
}

#[derive(Default)]
struct Pool {
    st: Mutex<PoolState>,
    cv: Condvar,
}

/// Locks a mutex, recovering the data of a poisoned one (a panic
/// elsewhere aborts the process in release builds anyway).
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// The Windows network backend. See the module docs.
pub struct WinBackend {
    t0: Instant,
    inbox: Inbox,
    rx: Mutex<Receiver<Inbound>>,
    workers: Mutex<Workers>,
    pool: Arc<Pool>,
    pool_threads: Mutex<Vec<JoinHandle<()>>>,
    rto_noted: AtomicBool,
    udp_errors: Arc<AtomicU64>,
    udp_epoch: Arc<AtomicU64>,
    udp_tx: Mutex<Option<Sender<UdpJob>>>,
    udp_thread: Mutex<Option<JoinHandle<()>>>,
    udp_us_max: Arc<Mutex<(u64, u64)>>,
    neighbor: Mutex<(u64, u64, u64, usize)>,
    deny: Mutex<ExcludeList>,
    blocked: AtomicU64,
    timing: Mutex<Timing>,
}

/// Timing counters of the backend itself ([`WinStats`]).
#[derive(Default)]
struct Timing {
    submit_us_max: BTreeMap<&'static str, u64>,
    next_late_us_max: u64,
}

/// A short name of a command (for [`WinStats::submit_us_max`]).
fn cmd_kind(cmd: &Cmd) -> &'static str {
    match cmd {
        Cmd::Begin { .. } => "begin",
        Cmd::Ping { .. } => "ping",
        Cmd::Neighbors { .. } => "neighbors",
        Cmd::Udp { .. } => "udp",
        Cmd::Tcp { .. } => "tcp",
        Cmd::Ptr { .. } => "ptr",
        Cmd::Http { .. } => "http",
        Cmd::CancelAll => "cancel",
    }
}

impl std::fmt::Debug for WinBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WinBackend").finish_non_exhaustive()
    }
}

impl Default for WinBackend {
    fn default() -> Self {
        WinBackend::new()
    }
}

impl WinBackend {
    /// A backend with no workers yet: they start on the first
    /// [`Cmd::Begin`] (or the first command that needs them).
    pub fn new() -> WinBackend {
        let (tx, rx) = mpsc::sync_channel(INBOUND_CAPACITY);
        WinBackend {
            t0: Instant::now(),
            inbox: Inbox {
                tx,
                dropped: Arc::new(AtomicU64::new(0)),
            },
            rx: Mutex::new(rx),
            workers: Mutex::new(Workers::default()),
            pool: Arc::new(Pool::default()),
            pool_threads: Mutex::new(Vec::new()),
            rto_noted: AtomicBool::new(false),
            udp_errors: Arc::new(AtomicU64::new(0)),
            udp_epoch: Arc::new(AtomicU64::new(0)),
            udp_tx: Mutex::new(None),
            udp_thread: Mutex::new(None),
            udp_us_max: Arc::new(Mutex::new((0, 0))),
            neighbor: Mutex::new((0, 0, 0, 0)),
            deny: Mutex::new(ExcludeList::new()),
            blocked: AtomicU64::new(0),
            timing: Mutex::new(Timing::default()),
        }
    }

    /// The counters so far.
    pub fn stats(&self) -> WinStats {
        let (calls, total, max, rows) = *lock(&self.neighbor);
        let w = lock(&self.workers);
        let timing = lock(&self.timing);
        WinStats {
            dropped_replies: self.inbox.dropped.load(Ordering::Relaxed),
            neighbor_calls: calls,
            neighbor_us_total: total,
            neighbor_us_max: max,
            neighbor_rows_max: rows,
            udp_send_errors: self.udp_errors.load(Ordering::Relaxed),
            udp_send_us_max: *lock(&self.udp_us_max),
            http_outcomes: lock(&self.pool.st).outcomes.clone(),
            ptr_index_refused: w
                .ptr
                .as_ref()
                .is_some_and(PtrResolver::interface_index_refused),
            icmp_outstanding: w.pinger.as_ref().map_or(0, Pinger::outstanding)
                + w.retired.iter().map(Pinger::outstanding).sum::<usize>(),
            blocked: self.blocked.load(Ordering::Relaxed),
            submit_us_max: timing.submit_us_max.clone(),
            next_late_us_max: timing.next_late_us_max,
        }
    }

    /// A second safety rail below the pipeline's own guard: from now on
    /// every command that would send a unicast packet to, or ask a DNS
    /// server about, an address in `list` is dropped unsent and counted
    /// in [`WinStats::blocked`]. Only the address and range entries can
    /// be enforced here (the backend does not know MACs). The CLI sets
    /// its `--exclude` list.
    pub fn set_exclude(&self, list: ExcludeList) {
        *lock(&self.deny) = list;
    }

    /// Whether `cmd` touches an address of the exclude list.
    fn denied(&self, cmd: &Cmd) -> bool {
        let deny = lock(&self.deny);
        if deny.ranges.is_empty() {
            return false;
        }
        let looked_up = match cmd {
            Cmd::Ptr { ip, .. } => Some(*ip),
            _ => None,
        };
        cmd.recipients()
            .into_iter()
            .chain(looked_up)
            .any(|ip| !ip.is_multicast() && deny.contains_ip(ip))
    }

    /// Number of HTTP worker threads started so far (≤ [`HTTP_WORKERS`]).
    pub fn http_threads(&self) -> usize {
        lock(&self.pool.st).threads
    }

    /// (Re)creates the ICMP and UDP workers for `key` when it changed (or
    /// when they could not be created before), and the TCP and DNS workers
    /// once. The caller reports a missing pinger
    /// ([`Note::IcmpUnavailable`]).
    fn ensure(&self, w: &mut Workers, key: WorkerKey) {
        let (source, multicast_if) = key;
        if w.key != Some(key) {
            if let Some(old) = w.pinger.take() {
                w.retired.push(old);
            }
            w.udp = None;
            w.key = Some(key);
        }
        if w.pinger.is_none() {
            match Pinger::new(source, ICMP_IN_FLIGHT, self.inbox.clone()) {
                Ok(p) => {
                    w.pinger = Some(p);
                    w.icmp_error = 0;
                }
                Err(e) => w.icmp_error = e.raw_os_error().map_or(0, |c| c as u32),
            }
        }
        if w.udp.is_none() {
            w.udp = UdpEndpoint::new(&UDP_KINDS, multicast_if, self.inbox.clone())
                .ok()
                .map(Arc::new);
        }
        // Pingers of earlier scans that have nothing pending close at once.
        let (idle, busy): (Vec<Pinger>, Vec<Pinger>) = std::mem::take(&mut w.retired)
            .into_iter()
            .partition(|p| p.outstanding() == 0);
        w.retired = busy;
        for p in idle {
            p.close();
        }
        if !w.tcp_tried {
            w.tcp_tried = true;
            match TcpProber::new(TCP_SOCKETS, self.inbox.clone()) {
                Ok(t) => w.tcp = Some(t),
                Err(e) => w.tcp_error = e.raw_os_error().unwrap_or(TCP_NO_PROBER),
            }
        }
        if !w.ptr_tried {
            w.ptr_tried = true;
            w.ptr = PtrResolver::new(self.inbox.clone()).ok();
        }
    }

    /// The workers, created with the default key if no `Begin` came yet.
    fn workers(&self) -> MutexGuard<'_, Workers> {
        let mut w = lock(&self.workers);
        if w.key.is_none() {
            self.ensure(&mut w, (None, None));
            if w.pinger.is_none() {
                self.inbox
                    .push(Reply::Note(Note::IcmpUnavailable(w.icmp_error)));
            }
        }
        w
    }

    fn neighbors(&self, if_index: u32) {
        let start = Instant::now();
        let rows = lanring_win::neighbors::neighbors(Some(if_index)).map_err(|e| e.kind());
        let us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        {
            let mut n = lock(&self.neighbor);
            n.0 += 1;
            n.1 = n.1.saturating_add(us);
            n.2 = n.2.max(us);
            n.3 = n.3.max(rows.as_ref().map_or(0, Vec::len));
        }
        self.inbox.push(Reply::Neighbors { if_index, rows });
    }

    fn http(&self, job: HttpJob) {
        let spawn = {
            let mut st = lock(&self.pool.st);
            if st.stop {
                return;
            }
            let job = HttpJob {
                epoch: st.epoch,
                ..job
            };
            st.queue.push_back(job);
            // A woken idle thread counts as idle until it takes its job,
            // so compare with the queue: two jobs and one idle thread
            // need a second thread.
            let spawn = st.queue.len() > st.idle && st.threads < HTTP_WORKERS;
            if spawn {
                st.threads += 1;
            }
            spawn
        };
        if spawn {
            let pool = Arc::clone(&self.pool);
            let inbox = self.inbox.clone();
            match std::thread::Builder::new()
                .name("lanring-http".into())
                .spawn(move || http_worker(&pool, &inbox))
            {
                Ok(h) => lock(&self.pool_threads).push(h),
                Err(e) => {
                    let mut st = lock(&self.pool.st);
                    st.threads -= 1;
                    if st.threads == 0 {
                        // Nobody will run the queue: fail it now.
                        let failed: Vec<HttpJob> = st.queue.drain(..).collect();
                        drop(st);
                        for j in failed {
                            self.inbox.push(Reply::Http(HttpReply {
                                ip: j.ip,
                                port: j.port,
                                tls: j.tls,
                                token: j.token,
                                result: Err(e.kind()),
                            }));
                        }
                    }
                    return;
                }
            }
        }
        self.pool.cv.notify_one();
    }

    /// Hands a datagram to the UDP send thread (started on first use).
    /// `sendto` can block for ~170-190 ms on Windows (measured on the
    /// real LAN; see the README), which must not stall the orchestrator.
    fn udp_send(&self, job: UdpJob) {
        let mut tx = lock(&self.udp_tx);
        if tx.is_none() {
            let (s, r) = mpsc::channel::<UdpJob>();
            let errors = Arc::clone(&self.udp_errors);
            let timing = Arc::clone(&self.udp_us_max);
            let epoch = Arc::clone(&self.udp_epoch);
            match std::thread::Builder::new()
                .name("lanring-udp-send".into())
                .spawn(move || udp_sender(&r, &epoch, &errors, &timing))
            {
                Ok(h) => {
                    *lock(&self.udp_thread) = Some(h);
                    *tx = Some(s);
                }
                Err(_) => {
                    // No thread: send here (slow, but nothing is lost).
                    drop(tx);
                    send_one(&job, &self.udp_errors, &self.udp_us_max);
                    return;
                }
            }
        }
        if let Some(t) = tx.as_ref()
            && let Err(mpsc::SendError(job)) = t.send(job)
        {
            send_one(&job, &self.udp_errors, &self.udp_us_max);
        }
    }

    fn cancel_all(&self) {
        // Datagrams still queued behind a slow `sendto` are dropped.
        self.udp_epoch.fetch_add(1, Ordering::SeqCst);
        {
            let w = lock(&self.workers);
            for p in w.pinger.iter().chain(&w.retired) {
                p.cancel_queued();
            }
            if let Some(t) = &w.tcp {
                t.cancel_all();
            }
            if let Some(d) = &w.ptr {
                d.cancel_all();
            }
        }
        let mut st = lock(&self.pool.st);
        st.queue.clear();
        st.epoch += 1;
    }
}

/// The UDP send thread: sends queued datagrams in order until the
/// backend drops the queue; datagrams queued before the last `CancelAll`
/// (an older epoch) are dropped unsent.
fn udp_sender(
    rx: &Receiver<UdpJob>,
    epoch: &AtomicU64,
    errors: &AtomicU64,
    timing: &Mutex<(u64, u64)>,
) {
    while let Ok(job) = rx.recv() {
        if job.epoch == epoch.load(Ordering::SeqCst) {
            send_one(&job, errors, timing);
        }
    }
}

fn send_one(job: &UdpJob, errors: &AtomicU64, timing: &Mutex<(u64, u64)>) {
    let start = Instant::now();
    if job.ep.send(job.kind, job.to, &job.payload).is_err() {
        errors.fetch_add(1, Ordering::Relaxed);
    }
    let us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
    let mut t = lock(timing);
    if job.to.ip().is_multicast() {
        t.1 = t.1.max(us);
    } else {
        t.0 = t.0.max(us);
    }
}

/// One HTTP worker: takes jobs until the pool stops.
fn http_worker(pool: &Pool, inbox: &Inbox) {
    loop {
        let job = {
            let mut st = lock(&pool.st);
            loop {
                if st.stop {
                    return;
                }
                if let Some(j) = st.queue.pop_front() {
                    break j;
                }
                st.idle += 1;
                st = pool.cv.wait(st).unwrap_or_else(|p| p.into_inner());
                st.idle -= 1;
            }
        };
        let connect = Duration::from_millis(u64::from(job.connect_ms.max(1)));
        let total = Duration::from_millis(u64::from(job.total_ms.clamp(1, HTTP_TOTAL_MAX_MS)));
        let cap = job.cap.clamp(1, HTTP_CAP_MAX);
        let result = if job.tls {
            lanring_win::http::https_get(job.ip, job.port, &job.path, connect, total, cap)
        } else {
            lanring_win::http::http_get(job.ip, job.port, &job.path, connect, total, cap)
        };
        // The outcome for the counters: `ok`, or the error kind plus the
        // raw OS / WinHTTP code when there is one (`Uncategorized/12175`).
        let outcome = match &result {
            Ok(_) => "ok".to_string(),
            Err(e) => match e.raw_os_error() {
                Some(code) => format!("{:?}/{code}", e.kind()),
                None => format!("{:?}", e.kind()),
            },
        };
        let result = result.map_err(|e| e.kind());
        let current = {
            let mut st = lock(&pool.st);
            let outcome = format!("{}:{outcome}", if job.tls { "https" } else { "http" });
            *st.outcomes.entry(outcome).or_insert(0) += 1;
            st.epoch == job.epoch && !st.stop
        };
        if current
            && !inbox.push(Reply::Http(HttpReply {
                ip: job.ip,
                port: job.port,
                tls: job.tls,
                token: job.token,
                result,
            }))
        {
            return;
        }
    }
}

impl Backend for WinBackend {
    fn now_us(&self) -> u64 {
        u64::try_from(self.t0.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    fn adapters(&self) -> io::Result<Vec<Adapter>> {
        lanring_win::adapters::adapters()
    }

    fn computer_name(&self) -> String {
        lanring_win::adapters::computer_name()
    }

    fn submit(&self, cmd: Cmd) {
        if self.denied(&cmd) {
            self.blocked.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let kind = cmd_kind(&cmd);
        let start = Instant::now();
        match cmd {
            Cmd::Begin {
                if_index: _,
                source,
                multicast_if,
            } => {
                // A new scan: its notes are raised again (the pipeline
                // keeps one of each per scan).
                self.rto_noted.store(false, Ordering::SeqCst);
                let mut w = lock(&self.workers);
                self.ensure(&mut w, (source, multicast_if));
                let icmp = w.pinger.is_none().then_some(w.icmp_error);
                drop(w);
                if let Some(code) = icmp {
                    self.inbox.push(Reply::Note(Note::IcmpUnavailable(code)));
                }
            }
            Cmd::Ping {
                ip,
                timeout_ms,
                token,
            } => {
                let w = self.workers();
                match &w.pinger {
                    Some(p) => p.ping(ip, timeout_ms, token),
                    None => {
                        let code = w.icmp_error;
                        drop(w);
                        self.inbox.push(Reply::Echo(EchoReply {
                            ip,
                            token,
                            status: EchoStatus::Other(code),
                            rtt_ms: 0,
                            ttl: 0,
                        }));
                    }
                }
            }
            Cmd::Neighbors { if_index } => self.neighbors(if_index),
            Cmd::Udp { kind, to, payload } => {
                let ep = self.workers().udp.clone();
                match ep {
                    Some(ep) => self.udp_send(UdpJob {
                        ep,
                        kind,
                        to,
                        payload,
                        epoch: self.udp_epoch.load(Ordering::SeqCst),
                    }),
                    None => {
                        self.udp_errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            Cmd::Tcp {
                ip,
                port,
                timeout_ms,
                token,
            } => {
                let w = self.workers();
                match &w.tcp {
                    Some(t) => {
                        t.probe(ip, port, timeout_ms, token);
                        let unsupported = t.rto_ioctl_supported() == Some(false);
                        drop(w);
                        if unsupported && !self.rto_noted.swap(true, Ordering::SeqCst) {
                            self.inbox.push(Reply::Note(Note::RtoIoctlUnavailable));
                        }
                    }
                    None => {
                        let code = w.tcp_error;
                        drop(w);
                        self.inbox.push(Reply::Tcp(TcpResult {
                            ip,
                            port,
                            token,
                            state: TcpState::Error(code),
                            rtt_ms: 0.0,
                        }));
                    }
                }
            }
            Cmd::Ptr {
                ip,
                servers,
                timeout_ms,
                token,
            } => {
                let w = self.workers();
                let started = w
                    .ptr
                    .as_ref()
                    .is_some_and(|d| d.query(ip, &servers, 0, timeout_ms, token).is_ok());
                drop(w);
                if !started {
                    self.inbox.push(Reply::Ptr(PtrResult {
                        ip,
                        token,
                        name: None,
                        status: PTR_START_FAILED,
                    }));
                }
            }
            Cmd::Http {
                ip,
                port,
                tls,
                path,
                connect_ms,
                total_ms,
                cap,
                token,
            } => self.http(HttpJob {
                ip,
                port,
                tls,
                path,
                connect_ms,
                total_ms,
                cap,
                token,
                epoch: 0,
            }),
            Cmd::CancelAll => self.cancel_all(),
        }
        let us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let mut t = lock(&self.timing);
        let max = t.submit_us_max.entry(kind).or_insert(0);
        *max = (*max).max(us);
    }

    fn next(&self, deadline_us: u64) -> Option<Reply> {
        let rx = lock(&self.rx);
        let now = self.now_us();
        let item = if deadline_us <= now {
            rx.try_recv().ok()
        } else {
            let got = rx
                .recv_timeout(Duration::from_micros(deadline_us - now))
                .ok();
            if got.is_none() {
                let late = self.now_us().saturating_sub(deadline_us);
                let mut t = lock(&self.timing);
                t.next_late_us_max = t.next_late_us_max.max(late);
            }
            got
        };
        match item {
            Some(Inbound::Reply(r)) => Some(r),
            Some(Inbound::Wake) | None => None,
        }
    }

    fn wake(&self) {
        let _ = self.inbox.tx.try_send(Inbound::Wake);
    }
}

impl Drop for WinBackend {
    fn drop(&mut self) {
        {
            let mut st = lock(&self.pool.st);
            st.stop = true;
            st.queue.clear();
        }
        self.pool.cv.notify_all();
        for h in std::mem::take(&mut *lock(&self.pool_threads)) {
            let _ = h.join();
        }
        // The UDP send thread drops what is still queued and ends.
        self.udp_epoch.fetch_add(1, Ordering::SeqCst);
        drop(lock(&self.udp_tx).take());
        if let Some(h) = lock(&self.udp_thread).take() {
            let _ = h.join();
        }
        let mut w = lock(&self.workers);
        w.udp = None;
        w.tcp = None;
        w.ptr = None;
        if let Some(p) = w.pinger.take() {
            p.close();
        }
        for p in std::mem::take(&mut w.retired) {
            p.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wake_interrupts_next() {
        let b = WinBackend::new();
        b.wake();
        let t = Instant::now();
        assert!(b.next(b.now_us() + 5_000_000).is_none());
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn next_times_out() {
        let b = WinBackend::new();
        let t = Instant::now();
        assert!(b.next(b.now_us() + 30_000).is_none());
        assert!(t.elapsed() >= Duration::from_millis(25));
    }

    /// An HTTP request to a closed loopback port reports its error with
    /// the token; one cancelled right after submitting reports nothing.
    #[test]
    fn http_pool_reports_and_cancels() {
        let b = WinBackend::new();
        let req = |token| Cmd::Http {
            ip: Ipv4Addr::LOCALHOST,
            port: 9,
            tls: false,
            path: "/".into(),
            connect_ms: 200,
            total_ms: 500,
            cap: 1024,
            token,
        };
        b.submit(req(7));
        match b.next(b.now_us() + 3_000_000) {
            Some(Reply::Http(h)) => {
                assert_eq!(h.token, 7);
                assert!(h.result.is_err());
            }
            other => panic!("expected an HTTP reply, got {other:?}"),
        }
        b.submit(req(8));
        b.submit(Cmd::CancelAll);
        assert!(b.next(b.now_us() + 700_000).is_none());
        assert!((1..=2).contains(&b.http_threads()));
        let outcomes: u32 = b.stats().http_outcomes.values().sum();
        assert!(outcomes >= 1);
        drop(b);
    }

    /// The backend's own exclude list drops unicast commands to listed
    /// hosts (nothing is sent; no reply comes).
    #[test]
    fn exclude_list_blocks_commands() {
        let b = WinBackend::new();
        b.set_exclude("127.0.0.0/8".parse().unwrap());
        b.submit(Cmd::Http {
            ip: Ipv4Addr::LOCALHOST,
            port: 9,
            tls: false,
            path: "/".into(),
            connect_ms: 200,
            total_ms: 500,
            cap: 1024,
            token: 1,
        });
        b.submit(Cmd::Ptr {
            ip: Ipv4Addr::new(10, 0, 0, 1),
            servers: vec![Ipv4Addr::LOCALHOST],
            timeout_ms: 100,
            token: 2,
        });
        b.submit(Cmd::Ptr {
            ip: Ipv4Addr::LOCALHOST,
            servers: vec![Ipv4Addr::new(10, 0, 0, 1)],
            timeout_ms: 100,
            token: 3,
        });
        assert_eq!(b.stats().blocked, 3);
        assert_eq!(b.http_threads(), 0);
        assert!(b.next(b.now_us() + 200_000).is_none());
    }
}
