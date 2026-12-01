//! Scan jobs and their public types (SPEC.md §2.2).
//!
//! [`ScanJob::start`] checks the request against the safety rules (caps,
//! refused scopes, public ranges; [`StartError`]), picks the target
//! ([`plan`]) and spawns one orchestrator thread that runs the pipeline of
//! [`crate::pipeline`] over the given [`Backend`]. The caller reads
//! [`ScanEvent`]s with [`ScanJob::try_iter`] whenever `notify` fires (the
//! GUI's `request_repaint`, a no-op in the CLI) and gets the final
//! [`ScanSummary`] from [`ScanJob::wait`] or the [`ScanEvent::Done`] event.
//!
//! Events are coalesced: [`ScanEvent::HostUpdated`] at most 20 times a
//! second per host, [`ScanEvent::Progress`] at most 10 times a second
//! (both measured in the backend's clock). A host is announced once with
//! [`ScanEvent::HostFound`]; every later event for it carries the full
//! snapshot. The host list in [`ScanSummary::hosts`] is authoritative:
//! after a cancel, the last updates of a host may only be there.
//!
//! [`ScanJob::cancel`] sets a flag, wakes the orchestrator, which sends
//! [`Cmd::CancelAll`](crate::backend::Cmd::CancelAll) and emits
//! `Done { cancelled: true }` at once. Dropping a job cancels it.
//!
//! A backend serves one scan at a time (one inbound stream, one
//! `CancelAll`), so jobs on the same backend are serialized: a job's
//! orchestrator waits until the previous job on that backend has ended
//! (its `CancelAll` sent) before it submits anything. "Stop, then scan
//! again" is therefore safe without joining the old job first; a job
//! cancelled while it waits ends with an empty `Done { cancelled: true }`
//! without touching the backend.

use std::fmt;
use std::io;
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

use lanring_core::addr::{RangeSpec, Scope};
use lanring_core::host::Host;
use lanring_core::known::{KnownStore, NetworkIdentity};
use lanring_core::ports::DEFAULT_PORTS;
use lanring_core::{Ipv4Net, Mac};

use crate::backend::{Backend, Medium};
pub use crate::pipeline::{PlannedBatch, ScanPlan};

/// The hard maximum of addresses in one scan (SPEC.md §2.5).
pub const HARD_MAX_HOSTS: u32 = 65_536;
/// The default confirmation threshold ([`ScanOptions::max_hosts`]).
pub const DEFAULT_MAX_HOSTS: u32 = 4096;

// ---------------------------------------------------------------------------
// Request
// ---------------------------------------------------------------------------

/// What to scan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Target {
    /// The best adapter's network (SPEC.md §2.5): its on-link prefix when
    /// it is /22../30, the /24 around our address for /21 and larger, the
    /// same /24 routed for /31 and /32 or a tunnel / PPP adapter.
    #[default]
    Auto,
    /// Like [`Target::Auto`] on the adapter with this LUID.
    Adapter(u64),
    /// An explicit range; on-link where it lies inside an adapter's
    /// on-link prefix, routed elsewhere.
    Range(RangeSpec),
}

/// A set of hosts by IP, range or MAC (`--exclude`, the settings' exclude
/// list, and the "Don't probe" set).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExcludeList {
    /// Single addresses, CIDR networks and ranges (a CIDR entry covers its
    /// network and broadcast address too).
    pub ranges: Vec<RangeSpec>,
    /// MAC addresses: honored once the MAC is known (the neighbor table
    /// before the sweep, or ARP during it). Only IP entries guarantee that
    /// not even the first echo goes out.
    pub macs: Vec<Mac>,
}

impl ExcludeList {
    /// An empty list.
    pub fn new() -> ExcludeList {
        ExcludeList::default()
    }

    /// Whether the list is empty.
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty() && self.macs.is_empty()
    }

    /// Adds one address.
    pub fn add_ip(&mut self, ip: Ipv4Addr) {
        self.ranges.push(RangeSpec::single(ip));
    }

    /// Adds one MAC.
    pub fn add_mac(&mut self, mac: Mac) {
        self.macs.push(mac);
    }

    /// Whether `ip` is covered by an address or range entry.
    pub fn contains_ip(&self, ip: Ipv4Addr) -> bool {
        self.ranges.iter().any(|r| r.contains(ip))
    }

    /// Whether `mac` is listed.
    pub fn contains_mac(&self, mac: Mac) -> bool {
        self.macs.contains(&mac)
    }
}

impl FromStr for ExcludeList {
    type Err = String;

    /// Parses `ip|cidr|range|mac` entries separated by commas, semicolons
    /// or whitespace (`192.168.77.251,10.0.0.0/24,aa:bb:cc:dd:ee:ff`).
    fn from_str(s: &str) -> Result<ExcludeList, String> {
        let mut out = ExcludeList::new();
        for tok in s
            .split([',', ';', ' ', '\t', '\n', '\r'])
            .filter(|t| !t.is_empty())
        {
            if let Ok(r) = tok.parse::<RangeSpec>() {
                out.ranges.push(r);
            } else if let Ok(m) = tok.parse::<Mac>() {
                out.macs.push(m);
            } else {
                let shown: String = tok.chars().take(40).collect();
                return Err(format!("not an IP, range or MAC address: {shown}"));
            }
        }
        Ok(out)
    }
}

/// How to scan (SPEC.md §2.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanOptions {
    /// TCP ports to probe on every found host (empty = no port probes).
    pub ports: Vec<u16>,
    /// NBSTAT, mDNS and SSDP (names, services, UPnP descriptions).
    pub names: bool,
    /// DNS PTR queries to the adapter's DNS servers.
    pub dns: bool,
    /// Allow PTR queries to DNS servers that are not private or link-local
    /// (otherwise [`Note::PtrSkippedPublicDns`]).
    pub allow_public_dns: bool,
    /// HTTP(S) titles of open web ports and SSDP device descriptions.
    pub http: bool,
    /// ICMP echo timeout (default 1000 ms).
    pub icmp_timeout_ms: u32,
    /// TCP connect timeout; `None` = 400 ms on-link, 800 ms routed.
    pub tcp_timeout_ms: Option<u32>,
    /// When the alive set of a batch is published (default 2000 ms).
    pub sweep_ms: u32,
    /// Hosts that receive nothing at all.
    pub exclude: ExcludeList,
    /// Hosts that get ICMP only: no UDP, TCP or HTTP (merged with the
    /// known store's "Don't probe" devices).
    pub no_probe: ExcludeList,
    /// Gentle mode: ICMP paced 4 ms per packet, fewer sockets at once.
    pub gentle: bool,
    /// More addresses than this needs a confirmation
    /// ([`StartError::TooManyHosts`]); at most [`HARD_MAX_HOSTS`].
    pub max_hosts: u32,
    /// Allow non-private ranges (CGNAT, public, link-local).
    pub allow_public: bool,
    /// Discovery (ICMP sweep, neighbor table, multicast). `false` probes
    /// every address of the range at once without waiting for the sweep
    /// ("Re-probe host").
    pub discovery: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            ports: DEFAULT_PORTS.to_vec(),
            names: true,
            dns: true,
            allow_public_dns: false,
            http: true,
            icmp_timeout_ms: 1000,
            tcp_timeout_ms: None,
            sweep_ms: 2000,
            exclude: ExcludeList::new(),
            no_probe: ExcludeList::new(),
            gentle: false,
            max_hosts: DEFAULT_MAX_HOSTS,
            allow_public: false,
            discovery: true,
        }
    }
}

/// One scan request.
#[derive(Clone, Debug, Default)]
pub struct ScanRequest {
    /// What to scan.
    pub target: Target,
    /// The adapter (LUID) for a [`Target::Range`]; `None` = the one whose
    /// on-link prefix holds the range, else the best ranked.
    pub adapter: Option<u64>,
    /// How.
    pub opts: ScanOptions,
    /// The known store, read-only: its "Don't probe" flags are honored and
    /// [`ScanSummary::offline`] lists its devices that did not answer.
    pub known: Option<Arc<KnownStore>>,
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/// Whether a scan (or batch) is on the adapter's link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LinkScope {
    /// Inside the on-link prefix: neighbor table and multicast.
    OnLink,
    /// Outside it (or a tunnel / PPP adapter): ICMP, TCP, PTR, NBSTAT.
    Routed,
}

impl LinkScope {
    /// `on_link` or `routed` (the JSON value).
    pub fn as_str(self) -> &'static str {
        match self {
            LinkScope::OnLink => "on_link",
            LinkScope::Routed => "routed",
        }
    }
}

/// The adapter and network a scan runs on (the GUI's network card).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkInfo {
    /// The connection name ("Ethernet", "Wi-Fi").
    pub adapter: String,
    /// The adapter LUID.
    pub luid: u64,
    /// The interface index.
    pub if_index: u32,
    /// Wired, Wi-Fi or other.
    pub medium: Medium,
    /// Our address on it.
    pub ip: Ipv4Addr,
    /// The on-link prefix of that address.
    pub net: Ipv4Net,
    /// Our MAC.
    pub mac: Option<Mac>,
    /// The default gateway.
    pub gateway: Option<Ipv4Addr>,
    /// The DNS servers configured on the adapter (all of them; PTR uses
    /// only the private ones unless allowed).
    pub dns: Vec<Ipv4Addr>,
    /// The connection-specific DNS suffix (empty if none).
    pub dns_suffix: String,
}

/// What the scan is doing right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Phase {
    /// Before the first batch starts (reading the neighbor table).
    Preparing,
    /// ICMP sweep, neighbor polling and multicast discovery.
    Sweep,
    /// Waiting for cached neighbor entries to be confirmed (up to 7 s).
    Confirm,
    /// NBSTAT, mDNS, SSDP and PTR lookups.
    Names,
    /// TCP port probes.
    Ports,
    /// HTTP titles and SSDP descriptions.
    Http,
    /// Everything done; finalizing.
    Finishing,
}

impl Phase {
    /// A stable lower-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Preparing => "preparing",
            Phase::Sweep => "sweep",
            Phase::Confirm => "confirm",
            Phase::Names => "names",
            Phase::Ports => "ports",
            Phase::Http => "http",
            Phase::Finishing => "finishing",
        }
    }
}

/// A progress snapshot. `done` / `total` count the current phase's work:
/// addresses swept (Sweep), cached entries resolved (Confirm), lookups
/// (Names), port probes (Ports), requests (Http).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// The phase.
    pub phase: Phase,
    /// The current batch, 1-based (0 before the first).
    pub batch: u32,
    /// Number of batches.
    pub batches: u32,
    /// Work done in this phase.
    pub done: u32,
    /// Work known in this phase.
    pub total: u32,
    /// Hosts alive so far.
    pub alive: u32,
    /// Time since the start.
    pub elapsed_ms: u64,
}

/// Something worth telling the user (the status bar's warnings).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    /// The adapter's DNS servers are not private: no PTR lookups.
    PtrSkippedPublicDns,
    /// ICMP could not be used (`IcmpCreateFile` failed with this code).
    IcmpUnavailable(u32),
    /// `SIO_TCP_INITIAL_RTO` is not supported: closed ports look filtered.
    RtoIoctlUnavailable,
    /// An echo failed with `IP_NO_RESOURCES`: the neighbor cache is full.
    NeighborCacheFull,
    /// Only this PC and the gateway answered on Wi-Fi: the access point
    /// probably isolates clients.
    WifiIsolationSuspected,
    /// The adapter's network is larger than what is scanned (the GUI
    /// offers "Scan whole …").
    RangeClamped {
        /// The on-link network.
        network: Ipv4Net,
        /// What is scanned instead.
        scanned: Ipv4Net,
    },
    /// Multicast discovery got no reply at all (firewall, isolation).
    NoMulticastReplies,
    /// The neighbor table could not be read: ICMP-only discovery.
    NeighborTableUnavailable,
}

impl Note {
    /// The stable name used in JSON (`"PtrSkippedPublicDns"`, …).
    pub fn name(&self) -> &'static str {
        match self {
            Note::PtrSkippedPublicDns => "PtrSkippedPublicDns",
            Note::IcmpUnavailable(_) => "IcmpUnavailable",
            Note::RtoIoctlUnavailable => "RtoIoctlUnavailable",
            Note::NeighborCacheFull => "NeighborCacheFull",
            Note::WifiIsolationSuspected => "WifiIsolationSuspected",
            Note::RangeClamped { .. } => "RangeClamped",
            Note::NoMulticastReplies => "NoMulticastReplies",
            Note::NeighborTableUnavailable => "NeighborTableUnavailable",
        }
    }
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Note::IcmpUnavailable(c) => write!(f, "IcmpUnavailable({c})"),
            Note::RangeClamped { network, scanned } => {
                write!(f, "RangeClamped({network} -> {scanned})")
            }
            n => f.write_str(n.name()),
        }
    }
}

/// Per-source counters of one scan (coverage measurements, the CLI's
/// summary).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceStats {
    /// Hosts with ARP evidence.
    pub alive_arp: u32,
    /// Hosts with ICMP evidence.
    pub alive_icmp: u32,
    /// Hosts with TCP evidence.
    pub alive_tcp: u32,
    /// Hosts with UDP evidence (NBSTAT, mDNS, SSDP).
    pub alive_udp: u32,
    /// Hosts left `Unconfirmed`.
    pub unconfirmed: u32,
    /// Hosts with an NBSTAT name.
    pub names_nbns: u32,
    /// Hosts with an mDNS name.
    pub names_mdns: u32,
    /// Hosts with a DNS PTR name.
    pub names_dns: u32,
    /// Hosts with a UPnP friendlyName.
    pub names_ssdp: u32,
    /// Hosts with any display name.
    pub named: u32,
    /// Echo requests sent.
    pub sent_ping: u32,
    /// UDP datagrams sent (unicast and multicast).
    pub sent_udp: u32,
    /// TCP probes sent.
    pub sent_tcp: u32,
    /// PTR queries sent.
    pub sent_ptr: u32,
    /// HTTP requests sent.
    pub sent_http: u32,
    /// Neighbor table snapshots taken.
    pub neighbor_polls: u32,
    /// Echo replies that were not `Ok` (timeouts, unreachables, early
    /// completions: no evidence either way).
    pub echo_no_answer: u32,
    /// TCP probes that ended with a raw error.
    pub tcp_errors: u32,
    /// UDP datagrams ignored: from outside the scanned range, or over the
    /// per-host cap.
    pub udp_ignored: u32,
    /// Multicast replies received (SSDP + mDNS).
    pub multicast_replies: u32,
    /// Commands the last-line guard refused because they addressed an
    /// excluded or "Don't probe" host (normally 0).
    pub guard_blocked: u32,
    /// When the first batch's alive set was published (ms after start).
    pub alive_set_ms: Option<u64>,
}

/// The result of one scan.
#[derive(Clone, Debug, PartialEq)]
pub struct ScanSummary {
    /// Stopped by [`ScanJob::cancel`] (partial results).
    pub cancelled: bool,
    /// Duration (backend clock).
    pub elapsed_ms: u64,
    /// Hosts alive.
    pub alive: u32,
    /// Counters.
    pub per_source: SourceStats,
    /// Every host found (alive and unconfirmed), ascending by IP,
    /// shared MACs marked and classified.
    pub hosts: Vec<Host>,
    /// Known devices (from [`ScanRequest::known`]) in the range that did
    /// not answer: `OfflineKnown` at their last IP.
    pub offline: Vec<Host>,
    /// Every note raised.
    pub notes: Vec<Note>,
    /// The network's identity for the known store (`None` without an
    /// adapter).
    pub identity: Option<NetworkIdentity>,
    /// The id of the matching known network, if the store had one.
    pub known_network: Option<String>,
    /// The scanned range.
    pub range: RangeSpec,
    /// On-link or routed (routed if any batch was).
    pub link: LinkScope,
    /// The adapter.
    pub network: Option<NetworkInfo>,
}

/// One event of a running scan.
#[derive(Clone, Debug, PartialEq)]
pub enum ScanEvent {
    /// The scan started.
    Started {
        /// The adapter, if one was chosen.
        network: Option<NetworkInfo>,
        /// The range.
        range: RangeSpec,
        /// On-link or routed.
        link: LinkScope,
        /// Number of /24 batches.
        batches: u32,
        /// Number of addresses.
        addresses: u32,
    },
    /// A host was found (alive, or unconfirmed at the end of the sweep).
    HostFound(Host),
    /// A found host changed (full snapshot). A host dropped during the
    /// confirm window comes with state `NoResponse`.
    HostUpdated(Host),
    /// Progress.
    Progress(Progress),
    /// A note.
    Note(Note),
    /// The scan ended (completed or cancelled).
    Done(Box<ScanSummary>),
}

/// A [`ScanEvent`] with the backend time it was emitted at.
#[derive(Clone, Debug, PartialEq)]
pub struct TimedEvent {
    /// Microseconds since the scan started (backend clock).
    pub at_us: u64,
    /// The event.
    pub event: ScanEvent,
}

/// Why a scan cannot start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartError {
    /// No usable adapter (none up with IPv4).
    NoAdapter,
    /// No adapter with this LUID.
    AdapterNotFound(u64),
    /// The range touches loopback, multicast or reserved space.
    Refused(Scope),
    /// The range is not private: needs `allow_public`.
    NeedsConfirmation(Scope),
    /// More addresses than [`ScanOptions::max_hosts`]: needs a
    /// confirmation (raise `max_hosts`).
    TooManyHosts {
        /// Addresses in the range.
        addresses: u64,
        /// The limit.
        max: u32,
        /// Estimated duration.
        eta_ms: u64,
    },
    /// More than [`HARD_MAX_HOSTS`] addresses.
    TooLarge {
        /// Addresses in the range.
        addresses: u64,
    },
    /// The orchestrator thread could not be started.
    Spawn(io::ErrorKind),
}

impl StartError {
    /// The CLI exit code (SPEC.md §6): 1 could not run, 3 refused by a
    /// safety rule.
    pub fn exit_code(&self) -> i32 {
        match self {
            StartError::NoAdapter | StartError::AdapterNotFound(_) | StartError::Spawn(_) => 1,
            StartError::Refused(_)
            | StartError::NeedsConfirmation(_)
            | StartError::TooManyHosts { .. }
            | StartError::TooLarge { .. } => 3,
        }
    }
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::NoAdapter => f.write_str("no usable network adapter"),
            StartError::AdapterNotFound(l) => write!(f, "no adapter with LUID {l:#x}"),
            StartError::Refused(s) => write!(f, "refusing to scan {s} addresses"),
            StartError::NeedsConfirmation(s) => {
                write!(f, "the range is {s}, not private (use --allow-public)")
            }
            StartError::TooManyHosts {
                addresses,
                max,
                eta_ms,
            } => write!(
                f,
                "{addresses} addresses is more than {max} (about {} s; raise --max-hosts)",
                eta_ms.div_ceil(1000)
            ),
            StartError::TooLarge { addresses } => {
                write!(f, "{addresses} addresses is more than {HARD_MAX_HOSTS}")
            }
            StartError::Spawn(k) => write!(f, "cannot start the scan thread: {k}"),
        }
    }
}

impl std::error::Error for StartError {}

/// Resolves a request to a [`ScanPlan`] (adapter, range, batches, link)
/// and applies the safety rules, without sending anything. The GUI uses
/// it for the confirmation dialogs; [`ScanJob::start`] calls it first.
pub fn plan(backend: &dyn Backend, req: &ScanRequest) -> Result<ScanPlan, StartError> {
    crate::pipeline::plan(backend, req)
}

// ---------------------------------------------------------------------------
// Job
// ---------------------------------------------------------------------------

/// Where the orchestrator sends events.
pub(crate) struct EventSink {
    tx: Sender<TimedEvent>,
    notify: Arc<dyn Fn() + Send + Sync>,
}

impl EventSink {
    /// Sends one event and calls `notify`.
    pub(crate) fn emit(&self, at_us: u64, event: ScanEvent) {
        let _ = self.tx.send(TimedEvent { at_us, event });
        (self.notify)();
    }
}

/// Job serials, put into every token so replies of an earlier job on the
/// same backend are never mistaken for this one's.
static NEXT_SERIAL: AtomicU64 = AtomicU64::new(1);

/// The backends a job is running on (by the address of the shared
/// backend object; the running job holds an `Arc` to it, so the address
/// cannot be reused while it is listed).
static BUSY: Mutex<Vec<usize>> = Mutex::new(Vec::new());
static BUSY_CV: Condvar = Condvar::new();

fn busy() -> MutexGuard<'static, Vec<usize>> {
    BUSY.lock().unwrap_or_else(|p| p.into_inner())
}

/// Holds a backend for one job; released on drop.
struct BackendLease(usize);

impl BackendLease {
    /// Waits until no other job runs on the backend `key`. `None` when
    /// `cancel` is set while waiting.
    fn acquire(key: usize, cancel: &AtomicBool) -> Option<BackendLease> {
        let mut g = busy();
        loop {
            if !g.contains(&key) {
                g.push(key);
                return Some(BackendLease(key));
            }
            if cancel.load(Ordering::SeqCst) {
                return None;
            }
            g = match BUSY_CV.wait_timeout(g, Duration::from_millis(20)) {
                Ok((g, _)) => g,
                Err(p) => p.into_inner().0,
            };
        }
    }
}

impl Drop for BackendLease {
    fn drop(&mut self) {
        busy().retain(|k| *k != self.0);
        BUSY_CV.notify_all();
    }
}

/// The summary of a job that never ran (cancelled while waiting for its
/// backend) or whose thread died.
fn empty_summary(plan: &ScanPlan) -> ScanSummary {
    ScanSummary {
        cancelled: true,
        elapsed_ms: 0,
        alive: 0,
        per_source: SourceStats::default(),
        hosts: Vec::new(),
        offline: Vec::new(),
        notes: Vec::new(),
        identity: None,
        known_network: None,
        range: plan.range,
        link: plan.link,
        network: plan.network.clone(),
    }
}

/// A running (or finished) scan. See the module docs.
pub struct ScanJob {
    rx: Receiver<TimedEvent>,
    cancel: Arc<AtomicBool>,
    backend: Arc<dyn Backend>,
    thread: Option<JoinHandle<ScanSummary>>,
    plan: ScanPlan,
    /// The summary once [`ScanJob::wait`] or the thread delivered it.
    done: Mutex<Option<ScanSummary>>,
}

impl fmt::Debug for ScanJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanJob")
            .field("range", &self.plan.range)
            .field("cancelled", &self.cancel.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl ScanJob {
    /// Plans the scan (see [`plan`]) and starts its orchestrator thread.
    /// `notify` is called after every event (from the scan thread).
    pub fn start(
        backend: Arc<dyn Backend>,
        req: ScanRequest,
        notify: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<ScanJob, StartError> {
        let plan = crate::pipeline::plan(&*backend, &req)?;
        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let serial = NEXT_SERIAL.fetch_add(1, Ordering::Relaxed);
        let sink = EventSink { tx, notify };
        let thread_plan = plan.clone();
        let thread_backend = Arc::clone(&backend);
        let thread_cancel = Arc::clone(&cancel);
        let thread = std::thread::Builder::new()
            .name("lanring-scan".into())
            .spawn(move || {
                let key = Arc::as_ptr(&thread_backend).cast::<()>() as usize;
                let Some(_lease) = BackendLease::acquire(key, &thread_cancel) else {
                    let summary = empty_summary(&thread_plan);
                    sink.emit(0, ScanEvent::Done(Box::new(summary.clone())));
                    return summary;
                };
                crate::pipeline::run(
                    thread_backend,
                    thread_plan,
                    req,
                    sink,
                    thread_cancel,
                    serial,
                )
            })
            .map_err(|e| StartError::Spawn(e.kind()))?;
        Ok(ScanJob {
            rx,
            cancel,
            backend,
            thread: Some(thread),
            plan,
            done: Mutex::new(None),
        })
    }

    /// The plan the job runs.
    pub fn plan(&self) -> &ScanPlan {
        &self.plan
    }

    /// Stops the scan: the orchestrator cancels all backend work and emits
    /// `Done { cancelled: true }` at once.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        self.backend.wake();
    }

    /// Whether [`ScanJob::cancel`] was called.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    /// Whether the orchestrator thread has ended.
    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(|t| t.is_finished())
    }

    /// The events emitted since the last call, without blocking.
    pub fn try_iter(&self) -> impl Iterator<Item = ScanEvent> + '_ {
        self.rx.try_iter().map(|e| e.event)
    }

    /// Like [`ScanJob::try_iter`], with the time of each event.
    pub fn try_iter_timed(&self) -> impl Iterator<Item = TimedEvent> + '_ {
        self.rx.try_iter()
    }

    /// Waits up to `timeout` for the next event.
    pub fn recv_timeout(&self, timeout: std::time::Duration) -> Option<TimedEvent> {
        self.rx.recv_timeout(timeout).ok()
    }

    /// Waits for the scan to end and returns its summary. Events not read
    /// yet are dropped with the job.
    pub fn wait(mut self) -> ScanSummary {
        self.join_inner()
    }

    /// Waits for the end, keeping the job (and its unread events).
    pub fn join(&mut self) -> ScanSummary {
        self.join_inner()
    }

    fn join_inner(&mut self) -> ScanSummary {
        if let Some(t) = self.thread.take() {
            let summary = t.join().unwrap_or_else(|_| self.fallback_summary());
            if let Ok(mut d) = self.done.lock() {
                *d = Some(summary);
            }
        }
        self.done
            .lock()
            .ok()
            .and_then(|d| d.clone())
            .unwrap_or_else(|| self.fallback_summary())
    }

    /// The summary of a job whose thread died (not expected).
    fn fallback_summary(&self) -> ScanSummary {
        empty_summary(&self.plan)
    }
}

impl Drop for ScanJob {
    /// Cancels a job that is still running (does not wait).
    fn drop(&mut self) {
        if self.thread.as_ref().is_some_and(|t| !t.is_finished()) {
            self.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclude_list_parses_ips_ranges_and_macs() {
        let l: ExcludeList = "192.168.77.251, 10.0.0.0/24;aa:bb:cc:dd:ee:ff 172.16.0.5-9"
            .parse()
            .unwrap();
        assert!(l.contains_ip(Ipv4Addr::new(192, 168, 77, 251)));
        assert!(!l.contains_ip(Ipv4Addr::new(192, 168, 77, 247)));
        // A CIDR entry covers its network and broadcast address too.
        assert!(l.contains_ip(Ipv4Addr::new(10, 0, 0, 0)));
        assert!(l.contains_ip(Ipv4Addr::new(10, 0, 0, 255)));
        assert!(l.contains_ip(Ipv4Addr::new(172, 16, 0, 7)));
        assert!(l.contains_mac("AA-BB-CC-DD-EE-FF".parse().unwrap()));
        assert!("nonsense".parse::<ExcludeList>().is_err());
        assert!("".parse::<ExcludeList>().unwrap().is_empty());
    }

    #[test]
    fn exit_codes() {
        assert_eq!(StartError::NoAdapter.exit_code(), 1);
        assert_eq!(StartError::Refused(Scope::Loopback).exit_code(), 3);
        assert_eq!(StartError::TooLarge { addresses: 1 << 20 }.exit_code(), 3);
    }
}
