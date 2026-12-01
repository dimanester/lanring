//! The scan orchestrator: one deterministic state machine per scan
//! (SPEC.md §2.4, §2.5).
//!
//! `plan` ([`crate::scan::plan`]) turns a [`ScanRequest`] into a
//! [`ScanPlan`] (adapter, range, `/24` batches, on-link or routed per
//! batch) and applies the safety rules. `run` then drives the plan on the orchestrator thread: it is a
//! single loop over [`Backend::next`] with timers, work queues and
//! per-host records, and everything it does depends only on the replies
//! and the backend clock, so the simulator reproduces a scan exactly.
//!
//! # Timeline of an on-link batch (t = batch start)
//!
//! | t | code |
//! |---|---|
//! | before 0 | `Cmd::Begin`, then one neighbor snapshot (`first_snapshot`): network identity, known-store "Don't probe" flags, MAC excludes mapped to IPs. Batch 0 starts when it arrives (or after 500 ms). |
//! | 0 | `start_batch`: self (adapter MAC, `computer_name()`, never pinged) and the gateway; rows of the last snapshot applied (Reachable = ARP evidence, Stale / Delay / Probe / Permanent = candidate); ICMP kick 1 to every host except self and excluded ones (gentle: 4 ms apart); multicast SSDP M-SEARCH + mDNS `_services` (first on-link batch only). |
//! | 0.5 s | `Timer::Multicast`: the second multicast round. |
//! | every 100 ms | `request_snapshot`: neighbor polling while a batch sweeps or the next one waits for pacing. |
//! | on evidence | `maybe_followups` once the MAC is known from ARP (so MAC excludes and "Don't probe" by MAC apply) or the sweep is over: NBSTAT and mDNS reverse PTR (each retried once after 600 ms), unicast SSDP, DNS PTR (≤ 32 at once, 1.5 s), all TCP ports (≤ 256 sockets). Open 80/8080/5000 and 443/8443 queue an HTTP title (≤ 8 at once); a valid SSDP `LOCATION` queues the device description (≤ 4 at once, ≤ 64 per scan). |
//! | 1.2 s | `Timer::Kick2`: a second echo to every host not alive yet. Non-`Ok` echo results are no evidence at all (on-link `DestUnreachable` = no answer; early completions say nothing). |
//! | 2.0 s | `Timer::SweepEnd` takes one more snapshot, then `finish_sweep`: candidates without evidence are published `Unconfirmed` and get the follow-ups (TCP or NBSTAT replies confirm ICMP-dropping PCs). |
//! | 2–7 s | polling every 250 ms while unconfirmed hosts remain: Reachable confirms them, Unreachable drops them (`HostUpdated` with `NoResponse`). `Timer::ConfirmEnd` closes the window; the rest stays `Unconfirmed`. |
//! | 10 s | `Timer::Deadline`: the batch's queued and outstanding work is abandoned (late replies are ignored). |
//!
//! The times are those of the default 2 s sweep; a longer sweep moves the
//! confirm window and the deadline with it ([`confirm_ms`],
//! [`deadline_ms`]). With discovery off (re-probe) the follow-ups start at
//! once, or once the MAC is known when an exclude or "Don't probe" rule
//! is keyed by MAC. The network and broadcast addresses of the adapter's
//! prefix are treated as excluded.
//!
//! Follow-up work is global, so names, ports and titles of one batch run
//! while the next batch sweeps. The next on-link batch starts when the
//! previous one has swept and the pacing rule holds: fewer than 64
//! `Incomplete` rows plus `Unreachable` rows that were not `Unreachable`
//! when the previous batch started, or 3 s after its sweep ended. Routed
//! batches (no neighbor table, no multicast, no mDNS / SSDP / HTTP; alive
//! by ICMP or a TCP answer on 80, 443, 22, 445, 3389 when ports are on and
//! the range is ≤ /20) run up to four at once.
//!
//! The scan ends when every batch has swept and closed its confirm window
//! and no work is queued or outstanding (and no host update is waiting
//! for its coalescing slot), or at the last batch's hard deadline. A
//! cancel ends it at once. Either way `Cmd::CancelAll` is sent when work
//! is still outstanding, the hosts are finalized (`mark_shared_macs`, then
//! `classify` with the short IEEE vendor) and `Done` is emitted.
//!
//! # Safety rails
//!
//! Every command goes through `Orch::send`, a last-line guard that refuses
//! any unicast command to an excluded host and anything but ICMP to a
//! "Don't probe" host (counted in [`SourceStats::guard_blocked`]); the
//! queues already filter them, so the guard normally never fires. Excluded
//! hosts can still appear passively (neighbor table, multicast replies).
//! UDP datagrams from outside the scanned range are ignored, and at most
//! 8 per host and protocol are parsed.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use lanring_core::addr::{Batch, RangeSpec, Scope, is_private, scope_of};
use lanring_core::classify::classify;
use lanring_core::host::{
    Host, HostState, HttpInfo, MacSource, NameSource, PortState, UpnpInfo, mark_shared_macs,
};
use lanring_core::known::{DeviceKey, KnownNetwork, NetworkIdentity};
use lanring_core::oui;
use lanring_core::ports::http_probe;
use lanring_core::proto::ssdp::Location;
use lanring_core::proto::{dns, http, nbstat, ssdp};
use lanring_core::{Ipv4Net, Mac};
use lanring_win::adapters::rank;

use crate::backend::{
    Adapter, Backend, Cmd, EchoStatus, HttpReply, Medium, Neighbor, NeighborState, PtrResult,
    Reply, TcpResult, TcpState, UdpKind, UdpReply,
};
use crate::scan::{
    EventSink, HARD_MAX_HOSTS, LinkScope, NetworkInfo, Note, Phase, Progress, ScanEvent,
    ScanOptions, ScanRequest, ScanSummary, SourceStats, StartError, Target,
};

// ---------------------------------------------------------------------------
// Timing and limits (SPEC.md §2.4; M1 measurements in crates/win/README.md)
// ---------------------------------------------------------------------------

const MS: u64 = 1000;
/// Second ICMP kick.
pub const KICK2_MS: u64 = 1200;
/// Second multicast round.
pub const MULTICAST2_MS: u64 = 500;
/// Neighbor polling while sweeping.
pub const POLL_SWEEP_MS: u64 = 100;
/// Neighbor polling in the confirm window.
pub const POLL_CONFIRM_MS: u64 = 250;
/// End of the confirm window (with the default 2 s sweep; see
/// [`confirm_ms`]).
pub const CONFIRM_MS: u64 = 7000;
/// Hard per-batch deadline (with the default 2 s sweep; see
/// [`deadline_ms`]).
pub const DEADLINE_MS: u64 = 10_000;
/// The default sweep ([`ScanOptions::sweep_ms`]).
pub const DEFAULT_SWEEP_MS: u64 = 2000;
/// Pacing: the next on-link batch waits until fewer rows than this are
/// unresolved ...
pub const PACING_ROWS: usize = 64;
/// ... or this long after the previous sweep ended.
pub const PACING_CAP_MS: u64 = 3000;
/// How long batch 0 waits for the first neighbor snapshot.
const SNAPSHOT_WAIT_MS: u64 = 500;
/// A neighbor snapshot not answered within this is given up.
const SNAPSHOT_TIMEOUT_MS: u64 = 1000;
/// NBSTAT / mDNS reverse retry, and the wait after the retry.
pub const UDP_RETRY_MS: u64 = 600;
/// Wait for a unicast SSDP answer.
const SSDP_WAIT_MS: u64 = 1000;
/// Echoes in flight at once (four routed batches of 256; M1 measured no
/// API limit up to 4096).
const MAX_PINGS: usize = 1024;
/// Gentle mode: one echo per 4 ms.
const GENTLE_PING_US: u64 = 4000;
/// Gentle mode: how many echo slots a late wake-up may catch up on.
const GENTLE_CATCHUP: u64 = 4;
/// TCP sockets at once (gentle: 64).
const TCP_SOCKETS: usize = 256;
const TCP_SOCKETS_GENTLE: usize = 64;
/// TCP deadlines.
const TCP_ONLINK_MS: u32 = 400;
const TCP_ROUTED_MS: u32 = 800;
/// PTR queries at once, and their deadline.
const PTR_CONCURRENT: usize = 32;
const PTR_TIMEOUT_MS: u32 = 1500;
/// HTTP titles at once (gentle: 4), descriptions at once, descriptions per
/// scan.
const TITLES_CONCURRENT: usize = 8;
const TITLES_CONCURRENT_GENTLE: usize = 4;
const DESCS_CONCURRENT: usize = 4;
const MAX_DESCRIPTIONS: usize = 64;
/// HTTP connect timeout, hard deadline, and byte cap.
const HTTP_CONNECT_MS: u32 = 400;
const HTTP_TOTAL_MS: u32 = 2000;
const HTTP_CAP: usize = 64 * 1024;
/// UDP replies parsed per host and protocol.
pub const UDP_REPLIES_PER_HOST: u8 = 8;
/// Coalescing: one `HostUpdated` per host per 50 ms, one `Progress` per
/// 100 ms.
pub const HOST_EVENT_GAP_US: u64 = 50_000;
pub const PROGRESS_GAP_US: u64 = 100_000;
/// Routed batches sweeping at once.
const ROUTED_PARALLEL: usize = 4;
/// Ports that prove a routed host alive (SPEC.md §2.5).
pub const ROUTED_DISCOVERY_PORTS: [u16; 5] = [80, 443, 22, 445, 3389];
/// Routed TCP discovery only for ranges of at most this many addresses (a
/// /20).
const ROUTED_DISCOVERY_MAX: u64 = 4096;
/// Extra time before the pipeline gives up on a reply of its own accord.
const PING_GRACE_MS: u64 = 1000;
const TCP_GRACE_MS: u64 = 300;
const PTR_GRACE_MS: u64 = 500;
const HTTP_GRACE_MS: u64 = 500;

/// When a batch's confirm window closes, for a sweep of `sweep_ms`: 7 s,
/// or 5 s after a longer sweep ends (the window must follow the alive
/// set, or a `--sweep` near 7 s would leave no window at all).
pub fn confirm_ms(sweep_ms: u32) -> u64 {
    CONFIRM_MS.max(u64::from(sweep_ms) + (CONFIRM_MS - DEFAULT_SWEEP_MS))
}

/// A batch's hard deadline, for a sweep of `sweep_ms`: 10 s, or 8 s after
/// a longer sweep ends (a sweep that reached the deadline used to end the
/// scan before the alive set was published).
pub fn deadline_ms(sweep_ms: u32) -> u64 {
    DEADLINE_MS.max(u64::from(sweep_ms) + (DEADLINE_MS - DEFAULT_SWEEP_MS))
}

// ---------------------------------------------------------------------------
// Plan
// ---------------------------------------------------------------------------

/// One `/24` batch of a plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlannedBatch {
    /// The addresses.
    pub batch: Batch,
    /// Inside the adapter's on-link prefix (neighbor table, multicast).
    pub onlink: bool,
}

/// What a request resolves to (see [`crate::scan::plan`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanPlan {
    /// The adapter and its network; `None` when no adapter is usable (a
    /// range is then scanned routed).
    pub network: Option<NetworkInfo>,
    /// The range.
    pub range: RangeSpec,
    /// Routed if any batch is routed.
    pub link: LinkScope,
    /// The batches in scan order.
    pub batches: Vec<PlannedBatch>,
    /// Addresses scanned.
    pub addresses: u32,
    /// The worst scope of the range.
    pub scope: Scope,
    /// DNS servers PTR queries go to (private / link-local unless allowed,
    /// excluded ones removed; empty = no PTR).
    pub dns_servers: Vec<Ipv4Addr>,
    /// Notes known before the scan ([`Note::RangeClamped`],
    /// [`Note::PtrSkippedPublicDns`]).
    pub notes: Vec<Note>,
    /// A rough duration estimate.
    pub eta_ms: u64,
}

/// A rough duration for `onlink` on-link and `routed` routed batches:
/// about 2 s of sweep plus 1 s of pacing per on-link batch, routed
/// batches four at a time, and 5 s for the last names, ports and titles.
pub fn eta_ms(onlink: u64, routed: u64) -> u64 {
    let on = if onlink == 0 {
        0
    } else {
        onlink * 2000 + (onlink - 1) * 1000
    };
    let ro = routed.div_ceil(ROUTED_PARALLEL as u64) * 2500;
    on + ro + 5000
}

/// The usable addresses of an adapter: routable ones first.
fn own_address(a: &Adapter, want: Option<&RangeSpec>) -> Option<(Ipv4Addr, u8)> {
    if let Some(r) = want
        && let Some(&x) = a
            .ipv4
            .iter()
            .find(|(ip, p)| r.overlaps(Ipv4Net::new(*ip, *p)))
    {
        return Some(x);
    }
    a.ipv4
        .iter()
        .copied()
        .find(|(ip, _)| !ip.is_link_local() && !ip.is_loopback() && !ip.is_unspecified())
        .or_else(|| a.ipv4.first().copied())
}

/// The automatic range on an adapter (SPEC.md §2.5).
fn auto_range(a: &Adapter, notes: &mut Vec<Note>) -> Option<((Ipv4Addr, u8), RangeSpec)> {
    let (ip, prefix) = own_address(a, None)?;
    let net = Ipv4Net::new(ip, prefix);
    let block = Ipv4Net::block_24(ip);
    let range = match prefix {
        22..=30 => RangeSpec::net(net),
        0..=21 => {
            notes.push(Note::RangeClamped {
                network: net,
                scanned: block,
            });
            RangeSpec::net(block)
        }
        // /31 and /32: nothing on-link worth sweeping; the /24 routed.
        _ => RangeSpec::net(block),
    };
    Some(((ip, prefix), range))
}

/// Resolves the target, splits the range into batches and applies the
/// safety rules (SPEC.md §2.5): loopback / multicast / reserved refused,
/// non-private only with `allow_public`, more than `max_hosts` needs a
/// confirmation, more than 65,536 never.
pub(crate) fn plan(b: &dyn Backend, req: &ScanRequest) -> Result<ScanPlan, StartError> {
    let adapters = b.adapters().unwrap_or_default();
    let ranked: Vec<&Adapter> = rank(&adapters)
        .into_iter()
        .filter_map(|i| adapters.get(i))
        .collect();
    let mut notes = Vec::new();
    let (adapter, own, range) = match &req.target {
        Target::Auto => {
            let a = ranked
                .iter()
                .copied()
                .find(|a| a.has_routable_ipv4())
                .or_else(|| ranked.first().copied())
                .ok_or(StartError::NoAdapter)?;
            let (own, range) = auto_range(a, &mut notes).ok_or(StartError::NoAdapter)?;
            (Some(a), Some(own), range)
        }
        Target::Adapter(luid) => {
            let a = adapters
                .iter()
                .find(|a| a.luid == *luid)
                .ok_or(StartError::AdapterNotFound(*luid))?;
            let (own, range) = auto_range(a, &mut notes).ok_or(StartError::NoAdapter)?;
            (Some(a), Some(own), range)
        }
        Target::Range(r) => {
            let a = match req.adapter {
                Some(luid) => Some(
                    adapters
                        .iter()
                        .find(|a| a.luid == luid)
                        .ok_or(StartError::AdapterNotFound(luid))?,
                ),
                None => ranked
                    .iter()
                    .copied()
                    .find(|a| {
                        a.ipv4
                            .iter()
                            .any(|(ip, p)| r.overlaps(Ipv4Net::new(*ip, *p)))
                    })
                    .or_else(|| ranked.first().copied()),
            };
            let own = a.and_then(|a| own_address(a, Some(r)));
            (a, own, *r)
        }
    };

    let scope = range.scope();
    if scope.is_refused() {
        return Err(StartError::Refused(scope));
    }
    let addresses = range.host_count();
    if addresses > u64::from(HARD_MAX_HOSTS) {
        return Err(StartError::TooLarge { addresses });
    }
    let onlink_net = match (adapter, own) {
        (Some(a), Some((ip, p))) if !a.is_routed_only() && p < 31 => Some(Ipv4Net::new(ip, p)),
        _ => None,
    };
    let batches: Vec<PlannedBatch> = range
        .batches_24()
        .map(|batch| PlannedBatch {
            batch,
            onlink: onlink_net.is_some_and(|n| n.contains(batch.first) && n.contains(batch.last)),
        })
        .collect();
    let n_on = batches.iter().filter(|b| b.onlink).count() as u64;
    let n_ro = batches.len() as u64 - n_on;
    let eta = eta_ms(n_on, n_ro);
    let max = req.opts.max_hosts.min(HARD_MAX_HOSTS);
    if addresses > u64::from(max) {
        return Err(StartError::TooManyHosts {
            addresses,
            max,
            eta_ms: eta,
        });
    }
    if scope.needs_confirmation() && !req.opts.allow_public {
        return Err(StartError::NeedsConfirmation(scope));
    }

    let network = match (adapter, own) {
        (Some(a), Some((ip, prefix))) => {
            let net = Ipv4Net::new(ip, prefix);
            Some(NetworkInfo {
                adapter: a.friendly_name.clone(),
                luid: a.luid,
                if_index: a.if_index,
                medium: a.medium,
                ip,
                net,
                mac: a.mac.map(Mac).filter(|m| m.is_device()),
                gateway: a
                    .gateways
                    .iter()
                    .copied()
                    .find(|g| net.contains(*g))
                    .or_else(|| a.gateways.first().copied()),
                dns: a.dns.clone(),
                dns_suffix: a.dns_suffix.clone(),
            })
        }
        _ => None,
    };
    let mut dns_servers = Vec::new();
    if req.opts.names
        && req.opts.dns
        && let Some(n) = &network
    {
        let usable = |s: &Ipv4Addr| !req.opts.exclude.contains_ip(*s) && !s.is_unspecified();
        let lan = |s: &Ipv4Addr| matches!(scope_of(*s), Scope::Private | Scope::LinkLocal);
        dns_servers = if req.opts.allow_public_dns {
            n.dns.iter().copied().filter(usable).collect()
        } else {
            n.dns.iter().copied().filter(lan).filter(usable).collect()
        };
        // Only public servers configured (excluded private ones are the
        // user's choice, not a privacy skip).
        if !req.opts.allow_public_dns && !n.dns.is_empty() && !n.dns.iter().any(lan) {
            notes.push(Note::PtrSkippedPublicDns);
        }
        dns_servers.truncate(lanring_win::dns::MAX_SERVERS);
    }
    Ok(ScanPlan {
        network,
        range,
        link: if n_ro == 0 {
            LinkScope::OnLink
        } else {
            LinkScope::Routed
        },
        batches,
        addresses: u32::try_from(addresses).unwrap_or(u32::MAX),
        scope,
        dns_servers,
        notes,
        eta_ms: eta,
    })
}

// ---------------------------------------------------------------------------
// Runtime state
// ---------------------------------------------------------------------------

/// The pacing rule's count over a neighbor snapshot (SPEC.md §2.5, M1):
/// `Incomplete` rows plus the `Unreachable` rows that were not
/// `Unreachable` in `baseline` (the snapshot at the start of the batch
/// that just swept). Old `Unreachable` rows persist for minutes and are
/// not counted.
pub fn pacing_count(rows: &[Neighbor], baseline: &HashSet<Ipv4Addr>) -> usize {
    rows.iter()
        .filter(|r| match r.state {
            NeighborState::Incomplete => true,
            NeighborState::Unreachable => !baseline.contains(&r.ip),
            _ => false,
        })
        .count()
}

/// The NetBIOS form of a computer name: upper case, at most 15
/// characters (what NBSTAT would have returned).
pub fn netbios_name(name: &str) -> String {
    name.trim().to_uppercase().chars().take(15).collect()
}

/// The short IEEE vendor of a MAC, as `classify` wants it.
fn vendor_of(mac: Option<Mac>) -> Option<&'static str> {
    mac.and_then(oui::vendor).map(oui::short_vendor)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BState {
    Pending,
    Sweeping,
    Swept,
}

struct BatchRt {
    plan: PlannedBatch,
    state: BState,
    start: u64,
    /// `Unreachable` rows when the batch started (pacing baseline).
    baseline: HashSet<Ipv4Addr>,
    /// The sweep timer fired; waiting for its final snapshot.
    sweep_pending: bool,
    /// The confirm window closed (or was never needed).
    confirm_over: bool,
    /// Hosts published `Unconfirmed` and not resolved yet.
    unconfirmed: u32,
    /// The hard deadline passed: no more work for this batch.
    abandoned: bool,
}

impl BatchRt {
    fn contains(&self, ip: Ipv4Addr) -> bool {
        self.plan.batch.contains(ip)
    }

    fn done(&self) -> bool {
        self.abandoned
            || (self.state == BState::Swept && (self.confirm_over || self.unconfirmed == 0))
    }
}

/// A one-shot UDP name probe.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Probe {
    #[default]
    Idle,
    Open,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NameProto {
    Nbns,
    Mdns,
    Ssdp,
}

impl NameProto {
    fn index(self) -> usize {
        match self {
            NameProto::Nbns => 0,
            NameProto::Mdns => 1,
            NameProto::Ssdp => 2,
        }
    }
}

/// Everything known about one address.
struct Rec {
    host: Host,
    batch: usize,
    published: bool,
    alive_counted: bool,
    lost: bool,
    /// A Stale / Delay / Probe / Permanent neighbor entry was seen.
    candidate: bool,
    /// Published `Unconfirmed` and not resolved yet.
    unconfirmed: bool,
    followups: bool,
    last_emit: u64,
    dirty: bool,
    probes: [Probe; 3],
    replies: [u8; 3],
    ports: Vec<u16>,
    titles: Vec<(u16, bool)>,
    /// Valid SSDP locations seen (fetched once follow-ups started).
    locations: Vec<Location>,
    fetched: usize,
    /// An echo is queued (not sent yet). An echo in flight does not stop
    /// kick 2: in gentle mode the late kick-1 echoes are still out at
    /// 1.2 s and get their second chance too.
    ping_queued: bool,
    counted_mac: Option<Mac>,
    /// The last snapshot emitted: an update that would repeat it is
    /// skipped (every neighbor poll re-confirms Reachable hosts).
    last_sent: Option<Host>,
}

impl Rec {
    fn new(ip: Ipv4Addr, batch: usize) -> Rec {
        Rec {
            host: Host::new(ip),
            batch,
            published: false,
            alive_counted: false,
            lost: false,
            candidate: false,
            unconfirmed: false,
            followups: false,
            last_emit: 0,
            dirty: false,
            probes: [Probe::Idle; 3],
            replies: [0; 3],
            ports: Vec::new(),
            titles: Vec::new(),
            locations: Vec::new(),
            fetched: 0,
            ping_queued: false,
            counted_mac: None,
            last_sent: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Timer {
    /// Fallback start of batch 0, and the pacing cap.
    StartCheck,
    Kick2(usize),
    SweepEnd(usize),
    ConfirmEnd(usize),
    Deadline(usize),
    Multicast,
    UdpRetry(Ipv4Addr, NameProto),
    UdpDone(Ipv4Addr, NameProto),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendKind {
    Ping,
    Tcp,
    Ptr,
    Title,
    Desc,
}

#[derive(Clone, Copy, Debug)]
struct Pending {
    ip: Ipv4Addr,
    kind: PendKind,
}

#[derive(Clone, Debug)]
struct HttpJob {
    ip: Ipv4Addr,
    port: u16,
    tls: bool,
    path: String,
    desc: bool,
}

struct PacingWait {
    since: u64,
    baseline: HashSet<Ipv4Addr>,
    ok: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct Work {
    tcp_total: u32,
    tcp_done: u32,
    names_total: u32,
    names_done: u32,
    http_total: u32,
    http_done: u32,
    unconf_total: u32,
    unconf_done: u32,
}

type ProgressKey = (Phase, u32, u32, u32, u32);

struct Orch {
    b: Arc<dyn Backend>,
    plan: ScanPlan,
    opts: ScanOptions,
    known: Option<Arc<lanring_core::known::KnownStore>>,
    cancel: Arc<AtomicBool>,
    sink: EventSink,
    token_base: u64,
    seq: u64,
    t0: u64,
    now: u64,
    if_index: u32,
    self_ip: Option<Ipv4Addr>,
    self_mac: Option<Mac>,
    gateway: Option<Ipv4Addr>,
    onlink_net: Option<Ipv4Net>,
    computer_name: String,
    hosts: BTreeMap<Ipv4Addr, Rec>,
    batches: Vec<BatchRt>,
    next_batch: usize,
    awaiting_snapshot: bool,
    pacing: Option<PacingWait>,
    hard_deadline: u64,
    /// A deadline abandoned requests the backend still works on: the
    /// final `CancelAll` is due.
    abandoned_work: bool,
    timers: BTreeMap<(u64, u64), Timer>,
    outstanding: HashMap<u64, Pending>,
    expiries: BTreeSet<(u64, u64)>,
    ping_q: VecDeque<Ipv4Addr>,
    pings_inflight: usize,
    gentle_next: u64,
    tcp_q: VecDeque<(Ipv4Addr, u16)>,
    tcp_inflight: usize,
    ptr_q: VecDeque<Ipv4Addr>,
    ptr_inflight: usize,
    http_q: VecDeque<HttpJob>,
    titles_inflight: usize,
    descs_inflight: usize,
    descs_total: usize,
    udp_open: usize,
    poll_inflight: bool,
    last_poll: u64,
    neighbors_ok: bool,
    arp_mac: HashMap<Ipv4Addr, Mac>,
    last_rows: Vec<Neighbor>,
    excl_dyn: HashSet<Ipv4Addr>,
    no_probe_macs: HashSet<Mac>,
    no_probe_ips: HashSet<Ipv4Addr>,
    /// The last IPs of "Don't probe" devices keyed by MAC: treated as
    /// "Don't probe" while the address's MAC is not known (a re-probe of
    /// a device the neighbor table forgot, routed batches).
    no_probe_last: HashSet<Ipv4Addr>,
    known_net: Option<KnownNetwork>,
    mcast_sent: bool,
    dirty: BTreeSet<(u64, Ipv4Addr)>,
    mac_count: HashMap<Mac, u32>,
    retouch: Vec<Ipv4Addr>,
    alive: u32,
    progress_at: Option<u64>,
    progress_key: Option<ProgressKey>,
    progress_pending: bool,
    notes: Vec<Note>,
    stats: SourceStats,
    work: Work,
}

/// Runs one planned scan to its end on the calling thread (the job's
/// orchestrator thread) and returns the summary it also emitted as
/// [`ScanEvent::Done`].
pub(crate) fn run(
    b: Arc<dyn Backend>,
    plan: ScanPlan,
    req: ScanRequest,
    sink: EventSink,
    cancel: Arc<AtomicBool>,
    serial: u64,
) -> ScanSummary {
    let now = b.now_us();
    let net = plan.network.clone();
    let batches = plan
        .batches
        .iter()
        .map(|&p| BatchRt {
            plan: p,
            state: BState::Pending,
            start: 0,
            baseline: HashSet::new(),
            sweep_pending: false,
            confirm_over: !p.onlink,
            unconfirmed: 0,
            abandoned: false,
        })
        .collect();
    let computer_name = b.computer_name();
    let deadline0 = deadline_ms(req.opts.sweep_ms);
    let mut o = Orch {
        b,
        opts: req.opts,
        known: req.known,
        cancel,
        sink,
        token_base: (serial & 0xFFFF_FFFF) << 32,
        seq: 0,
        t0: now,
        now,
        if_index: net.as_ref().map_or(0, |n| n.if_index),
        self_ip: net.as_ref().map(|n| n.ip),
        self_mac: net.as_ref().and_then(|n| n.mac),
        gateway: net.as_ref().and_then(|n| n.gateway),
        onlink_net: net
            .as_ref()
            .filter(|_| plan.batches.iter().any(|b| b.onlink))
            .map(|n| n.net),
        computer_name,
        hosts: BTreeMap::new(),
        batches,
        next_batch: 0,
        awaiting_snapshot: false,
        pacing: None,
        hard_deadline: now + deadline0 * MS,
        abandoned_work: false,
        timers: BTreeMap::new(),
        outstanding: HashMap::new(),
        expiries: BTreeSet::new(),
        ping_q: VecDeque::new(),
        pings_inflight: 0,
        gentle_next: 0,
        tcp_q: VecDeque::new(),
        tcp_inflight: 0,
        ptr_q: VecDeque::new(),
        ptr_inflight: 0,
        http_q: VecDeque::new(),
        titles_inflight: 0,
        descs_inflight: 0,
        descs_total: 0,
        udp_open: 0,
        poll_inflight: false,
        last_poll: now,
        neighbors_ok: true,
        arp_mac: HashMap::new(),
        last_rows: Vec::new(),
        excl_dyn: HashSet::new(),
        no_probe_macs: HashSet::new(),
        no_probe_ips: HashSet::new(),
        no_probe_last: HashSet::new(),
        known_net: None,
        mcast_sent: false,
        dirty: BTreeSet::new(),
        mac_count: HashMap::new(),
        retouch: Vec::new(),
        alive: 0,
        progress_at: None,
        progress_key: None,
        progress_pending: false,
        notes: Vec::new(),
        stats: SourceStats::default(),
        work: Work::default(),
        plan,
    };
    o.run()
}

impl Orch {
    // -- main loop ----------------------------------------------------------

    fn run(&mut self) -> ScanSummary {
        self.emit(ScanEvent::Started {
            network: self.plan.network.clone(),
            range: self.plan.range,
            link: self.plan.link,
            batches: u32::try_from(self.plan.batches.len()).unwrap_or(u32::MAX),
            addresses: self.plan.addresses,
        });
        for n in self.plan.notes.clone() {
            self.add_note(n);
        }
        let onlink_any = self.plan.batches.iter().any(|b| b.onlink);
        self.b.submit(Cmd::Begin {
            if_index: self.if_index,
            source: onlink_any.then_some(self.self_ip).flatten(),
            multicast_if: onlink_any.then_some(self.self_ip).flatten(),
        });
        if self.if_index != 0 {
            self.awaiting_snapshot = true;
            self.request_snapshot();
            self.timer(self.now + SNAPSHOT_WAIT_MS * MS, Timer::StartCheck);
        } else {
            self.first_snapshot();
            self.try_start_batches();
        }
        loop {
            if self.cancel.load(Ordering::SeqCst) {
                return self.finish(true);
            }
            self.now = self.b.now_us().max(self.now);
            self.run_due();
            self.pump();
            self.flush_hosts();
            self.progress();
            if self.finished()
                || (self.next_batch >= self.batches.len() && self.now >= self.hard_deadline)
            {
                return self.finish(false);
            }
            let wake = self.next_wake().max(self.now + 1);
            if let Some(r) = self.b.next(wake) {
                self.now = self.b.now_us().max(self.now);
                self.handle(r);
            }
        }
    }

    fn finished(&self) -> bool {
        !self.awaiting_snapshot
            && self.next_batch >= self.batches.len()
            && self.batches.iter().all(BatchRt::done)
            && self.ping_q.is_empty()
            && self.tcp_q.is_empty()
            && self.ptr_q.is_empty()
            && self.http_q.is_empty()
            && self.outstanding.is_empty()
            && self.udp_open == 0
            && self.dirty.is_empty()
    }

    fn next_wake(&self) -> u64 {
        let mut w = self.hard_deadline;
        let mut take = |t: Option<u64>| {
            if let Some(t) = t {
                w = w.min(t);
            }
        };
        take(self.timers.keys().next().map(|k| k.0));
        take(self.expiries.first().map(|k| k.0));
        take(self.poll_due());
        if self.poll_inflight {
            // A snapshot that never comes back is given up (`run_due`).
            take(Some(self.last_poll + SNAPSHOT_TIMEOUT_MS * MS));
        }
        take(self.dirty.first().map(|k| k.0));
        if self.progress_pending {
            take(self.progress_at.map(|t| t + PROGRESS_GAP_US));
        }
        if self.opts.gentle && !self.ping_q.is_empty() && self.pings_inflight < MAX_PINGS {
            take(Some(self.gentle_next));
        }
        if self.batches.iter().any(|b| b.state == BState::Sweeping) {
            // Progress of a sweep moves with time: look again in 100 ms
            // (from now when the last check found nothing new).
            let at = self.progress_at.unwrap_or(self.now) + PROGRESS_GAP_US;
            take(Some(if at <= self.now {
                self.now + PROGRESS_GAP_US
            } else {
                at
            }));
        }
        w
    }

    fn run_due(&mut self) {
        while let Some(&(at, tok)) = self.expiries.first() {
            if at > self.now {
                break;
            }
            self.expiries.remove(&(at, tok));
            if let Some(p) = self.outstanding.remove(&tok) {
                self.complete(p);
            }
        }
        while let Some((&key, &t)) = self.timers.iter().next() {
            if key.0 > self.now {
                break;
            }
            self.timers.remove(&key);
            self.fire(t);
        }
        if self.poll_inflight && self.now >= self.last_poll + SNAPSHOT_TIMEOUT_MS * MS {
            // The snapshot never came back: carry on without it.
            self.poll_inflight = false;
            self.after_snapshot();
        }
        if let Some(at) = self.poll_due()
            && at <= self.now
        {
            self.request_snapshot();
        }
    }

    fn timer(&mut self, at: u64, t: Timer) {
        self.seq += 1;
        self.timers.insert((at, self.seq), t);
    }

    fn token(&mut self) -> u64 {
        self.seq += 1;
        self.token_base | (self.seq & 0xFFFF_FFFF)
    }

    fn track(&mut self, token: u64, ip: Ipv4Addr, kind: PendKind, expires: u64) {
        self.outstanding.insert(token, Pending { ip, kind });
        self.expiries.insert((expires, token));
    }

    /// Bookkeeping for a request that ended (reply, expiry or abandon).
    fn complete(&mut self, p: Pending) {
        match p.kind {
            PendKind::Ping => {
                self.pings_inflight = self.pings_inflight.saturating_sub(1);
            }
            PendKind::Tcp => {
                self.tcp_inflight = self.tcp_inflight.saturating_sub(1);
                self.work.tcp_done += 1;
            }
            PendKind::Ptr => {
                self.ptr_inflight = self.ptr_inflight.saturating_sub(1);
                self.work.names_done += 1;
            }
            PendKind::Title => {
                self.titles_inflight = self.titles_inflight.saturating_sub(1);
                self.work.http_done += 1;
            }
            PendKind::Desc => {
                self.descs_inflight = self.descs_inflight.saturating_sub(1);
                self.work.http_done += 1;
            }
        }
    }

    fn take(&mut self, token: u64) -> Option<Pending> {
        let p = self.outstanding.remove(&token)?;
        self.complete(p);
        Some(p)
    }

    // -- predicates -----------------------------------------------------------

    fn excluded(&self, ip: Ipv4Addr) -> bool {
        self.opts.exclude.contains_ip(ip) || self.excl_dyn.contains(&ip) || self.link_bcast(ip)
    }

    /// The network or broadcast address of the adapter's own prefix: a
    /// typed range may list them (`a.b.c.0-255`, a larger CIDR around the
    /// on-link /24), but an echo or datagram to them would reach every
    /// host on the link, excluded ones included, so they are treated as
    /// excluded.
    fn link_bcast(&self, ip: Ipv4Addr) -> bool {
        self.plan
            .network
            .as_ref()
            .is_some_and(|n| n.net.prefix() < 31 && n.net.contains(ip) && !n.net.is_host(ip))
    }

    fn no_probe(&self, ip: Ipv4Addr) -> bool {
        if self.opts.no_probe.contains_ip(ip) || self.no_probe_ips.contains(&ip) {
            return true;
        }
        match self.arp_mac.get(&ip) {
            Some(m) => self.no_probe_macs.contains(m) || self.opts.no_probe.contains_mac(*m),
            None => self.no_probe_last.contains(&ip),
        }
    }

    /// Whether any exclude or "Don't probe" rule is keyed by MAC (such a
    /// rule can only be checked once the host's MAC is known).
    fn mac_rules(&self) -> bool {
        !self.opts.exclude.macs.is_empty()
            || !self.opts.no_probe.macs.is_empty()
            || !self.no_probe_macs.is_empty()
    }

    fn is_self(&self, ip: Ipv4Addr) -> bool {
        self.self_ip == Some(ip)
    }

    /// A private host on the adapter's link: SSDP, mDNS and HTTP allowed.
    fn lan_ok(&self, ip: Ipv4Addr) -> bool {
        self.onlink_net.is_some_and(|n| n.is_host(ip)) && is_private(ip)
    }

    fn batch_of(&self, ip: Ipv4Addr) -> Option<usize> {
        let i = self.batches.partition_point(|b| b.plan.batch.last < ip);
        self.batches.get(i).filter(|b| b.contains(ip)).map(|_| i)
    }

    fn batch_started(&self, i: usize) -> bool {
        self.batches
            .get(i)
            .is_some_and(|b| b.state != BState::Pending)
    }

    fn batch_abandoned(&self, ip: Ipv4Addr) -> bool {
        self.batch_of(ip)
            .and_then(|i| self.batches.get(i))
            .is_none_or(|b| b.abandoned)
    }

    /// The record of `ip` (created on first use). `None` outside the
    /// range.
    fn rec(&mut self, ip: Ipv4Addr) -> Option<&mut Rec> {
        if !self.hosts.contains_key(&ip) {
            let b = self.batch_of(ip)?;
            let mut r = Rec::new(ip, b);
            if self.gateway == Some(ip) {
                r.host.mark_gateway();
            }
            self.hosts.insert(ip, r);
        }
        self.hosts.get_mut(&ip)
    }

    // -- sending ------------------------------------------------------------

    /// The last-line guard (see the module docs). Returns whether the
    /// command was submitted.
    fn send(&mut self, cmd: Cmd) -> bool {
        let blocked = match &cmd {
            Cmd::Ping { ip, .. } => self.excluded(*ip),
            Cmd::Udp { to, .. } => {
                let ip = *to.ip();
                !ip.is_multicast() && (self.excluded(ip) || self.no_probe(ip))
            }
            Cmd::Tcp { ip, .. } | Cmd::Http { ip, .. } => self.excluded(*ip) || self.no_probe(*ip),
            Cmd::Ptr { ip, servers, .. } => {
                self.excluded(*ip)
                    || self.no_probe(*ip)
                    || servers
                        .iter()
                        .any(|s| self.excluded(*s) || self.no_probe(*s))
            }
            Cmd::Begin { .. } | Cmd::Neighbors { .. } | Cmd::CancelAll => false,
        };
        if blocked {
            self.stats.guard_blocked += 1;
            return false;
        }
        match &cmd {
            Cmd::Ping { .. } => self.stats.sent_ping += 1,
            Cmd::Udp { .. } => self.stats.sent_udp += 1,
            Cmd::Tcp { .. } => self.stats.sent_tcp += 1,
            Cmd::Ptr { .. } => self.stats.sent_ptr += 1,
            Cmd::Http { .. } => self.stats.sent_http += 1,
            _ => {}
        }
        self.b.submit(cmd);
        true
    }

    fn request_snapshot(&mut self) {
        if self.if_index == 0 || self.poll_inflight {
            return;
        }
        self.poll_inflight = true;
        self.last_poll = self.now;
        self.stats.neighbor_polls += 1;
        self.b.submit(Cmd::Neighbors {
            if_index: self.if_index,
        });
    }

    /// When the next neighbor poll is due, if one is wanted.
    fn poll_due(&self) -> Option<u64> {
        if self.if_index == 0 || !self.neighbors_ok || self.poll_inflight {
            return None;
        }
        let sweeping = self
            .batches
            .iter()
            .any(|b| b.plan.onlink && b.state == BState::Sweeping);
        let confirming = self.batches.iter().any(|b| {
            b.plan.onlink && b.state == BState::Swept && !b.confirm_over && b.unconfirmed > 0
        });
        let iv = if sweeping || self.pacing.is_some() {
            POLL_SWEEP_MS
        } else if confirming {
            POLL_CONFIRM_MS
        } else {
            return None;
        };
        Some((self.last_poll + iv * MS).max(self.now))
    }

    /// Queues an echo to `ip`: kick 1 goes to everyone (an echo gives the
    /// RTT and TTL of hosts the neighbor table already showed), kick 2
    /// (`only_silent`) to hosts not alive yet.
    fn queue_ping(&mut self, ip: Ipv4Addr, only_silent: bool) {
        if self.is_self(ip) || self.excluded(ip) {
            return;
        }
        let Some(r) = self.rec(ip) else {
            return;
        };
        if r.ping_queued || (only_silent && r.host.is_alive()) {
            return;
        }
        r.ping_queued = true;
        self.ping_q.push_back(ip);
    }

    fn tcp_timeout(&self, ip: Ipv4Addr) -> u32 {
        let onlink = self
            .batch_of(ip)
            .and_then(|i| self.batches.get(i))
            .is_some_and(|b| b.plan.onlink);
        self.opts
            .tcp_timeout_ms
            .unwrap_or(if onlink { TCP_ONLINK_MS } else { TCP_ROUTED_MS })
    }

    fn pump(&mut self) {
        // ICMP.
        while self.pings_inflight < MAX_PINGS {
            if self.opts.gentle && self.now < self.gentle_next {
                break;
            }
            let Some(ip) = self.ping_q.pop_front() else {
                break;
            };
            if let Some(r) = self.hosts.get_mut(&ip) {
                r.ping_queued = false;
            }
            if self.excluded(ip) || self.batch_abandoned(ip) {
                continue;
            }
            let token = self.token();
            let timeout_ms = self.opts.icmp_timeout_ms.max(1);
            if self.send(Cmd::Ping {
                ip,
                timeout_ms,
                token,
            }) {
                self.pings_inflight += 1;
                let exp = self.now + (u64::from(timeout_ms) + PING_GRACE_MS) * MS;
                self.track(token, ip, PendKind::Ping, exp);
            }
            if self.opts.gentle {
                // Pace by schedule, not by wake-up: a wake that comes late
                // (Windows' timer tick is ~15.6 ms, so a 4 ms wait often
                // lasts 8-16 ms) sends the echoes that are due in a short
                // catch-up burst; after an idle gap the schedule restarts
                // from now. Measured on the real LAN: without this, gentle
                // mode sent one echo per ~7.7 ms and kick 2 never ran.
                let base = if self.gentle_next + GENTLE_CATCHUP * GENTLE_PING_US < self.now {
                    self.now
                } else {
                    self.gentle_next
                };
                self.gentle_next = base + GENTLE_PING_US;
            }
        }
        // TCP.
        let cap = if self.opts.gentle {
            TCP_SOCKETS_GENTLE
        } else {
            TCP_SOCKETS
        };
        while self.tcp_inflight < cap {
            let Some((ip, port)) = self.tcp_q.pop_front() else {
                break;
            };
            if self.excluded(ip) || self.no_probe(ip) || self.batch_abandoned(ip) {
                self.work.tcp_done += 1;
                continue;
            }
            let token = self.token();
            let timeout_ms = self.tcp_timeout(ip);
            if self.send(Cmd::Tcp {
                ip,
                port,
                timeout_ms,
                token,
            }) {
                self.tcp_inflight += 1;
                let exp = self.now + (u64::from(timeout_ms) + TCP_GRACE_MS) * MS;
                self.track(token, ip, PendKind::Tcp, exp);
            } else {
                self.work.tcp_done += 1;
            }
        }
        // PTR.
        while self.ptr_inflight < PTR_CONCURRENT {
            let Some(ip) = self.ptr_q.pop_front() else {
                break;
            };
            let servers: Vec<Ipv4Addr> = self
                .plan
                .dns_servers
                .iter()
                .copied()
                .filter(|s| !self.excluded(*s) && !self.no_probe(*s))
                .collect();
            if servers.is_empty()
                || self.excluded(ip)
                || self.no_probe(ip)
                || self.batch_abandoned(ip)
            {
                self.work.names_done += 1;
                continue;
            }
            let token = self.token();
            if self.send(Cmd::Ptr {
                ip,
                servers,
                timeout_ms: PTR_TIMEOUT_MS,
                token,
            }) {
                self.ptr_inflight += 1;
                let exp = self.now + (u64::from(PTR_TIMEOUT_MS) + PTR_GRACE_MS) * MS;
                self.track(token, ip, PendKind::Ptr, exp);
            } else {
                self.work.names_done += 1;
            }
        }
        // HTTP: titles and descriptions have separate caps; skip what does
        // not fit instead of blocking the queue.
        let title_cap = if self.opts.gentle {
            TITLES_CONCURRENT_GENTLE
        } else {
            TITLES_CONCURRENT
        };
        let mut i = 0;
        while i < self.http_q.len() {
            let fits = match self.http_q.get(i) {
                Some(j) if j.desc => self.descs_inflight < DESCS_CONCURRENT,
                Some(_) => self.titles_inflight < title_cap,
                None => break,
            };
            if !fits {
                if self.descs_inflight >= DESCS_CONCURRENT && self.titles_inflight >= title_cap {
                    break;
                }
                i += 1;
                continue;
            }
            let Some(job) = self.http_q.remove(i) else {
                break;
            };
            if self.excluded(job.ip) || self.no_probe(job.ip) || self.batch_abandoned(job.ip) {
                self.work.http_done += 1;
                continue;
            }
            let token = self.token();
            let kind = if job.desc {
                PendKind::Desc
            } else {
                PendKind::Title
            };
            if self.send(Cmd::Http {
                ip: job.ip,
                port: job.port,
                tls: job.tls,
                path: job.path,
                connect_ms: HTTP_CONNECT_MS,
                total_ms: HTTP_TOTAL_MS,
                cap: HTTP_CAP,
                token,
            }) {
                if job.desc {
                    self.descs_inflight += 1;
                } else {
                    self.titles_inflight += 1;
                }
                let exp = self.now + (u64::from(HTTP_TOTAL_MS) + HTTP_GRACE_MS) * MS;
                self.track(token, job.ip, kind, exp);
            } else {
                self.work.http_done += 1;
            }
        }
    }

    // -- batches ------------------------------------------------------------

    fn try_start_batches(&mut self) {
        while !self.awaiting_snapshot && self.next_batch < self.batches.len() {
            let i = self.next_batch;
            let sweeping = self
                .batches
                .iter()
                .filter(|b| b.state == BState::Sweeping)
                .count();
            let sweeping_onlink = self
                .batches
                .iter()
                .any(|b| b.state == BState::Sweeping && b.plan.onlink);
            let onlink = self.batches.get(i).is_some_and(|b| b.plan.onlink);
            if onlink {
                if sweeping > 0 || self.pacing.as_ref().is_some_and(|p| !p.ok) {
                    return;
                }
                self.pacing = None;
            } else if sweeping_onlink || sweeping >= ROUTED_PARALLEL {
                return;
            }
            self.start_batch(i);
        }
    }

    fn start_batch(&mut self, i: usize) {
        let now = self.now;
        let baseline: HashSet<Ipv4Addr> = self
            .last_rows
            .iter()
            .filter(|r| r.state == NeighborState::Unreachable)
            .map(|r| r.ip)
            .collect();
        let Some(bt) = self.batches.get_mut(i) else {
            return;
        };
        bt.state = BState::Sweeping;
        bt.start = now;
        bt.baseline = baseline;
        let plan = bt.plan;
        self.next_batch = i + 1;
        let deadline = deadline_ms(self.opts.sweep_ms) * MS;
        self.hard_deadline = self.hard_deadline.max(now + deadline);
        let sweep = u64::from(self.opts.sweep_ms.max(1));
        // 1.2 s with the default 2 s sweep; 60 % of a shorter sweep.
        let kick2 = if sweep > KICK2_MS {
            KICK2_MS
        } else {
            (sweep * 3 / 5).max(1)
        };
        if self.opts.discovery {
            self.timer(now + kick2 * MS, Timer::Kick2(i));
        }
        self.timer(now + sweep * MS, Timer::SweepEnd(i));
        if plan.onlink {
            self.timer(
                now + confirm_ms(self.opts.sweep_ms) * MS,
                Timer::ConfirmEnd(i),
            );
        }
        self.timer(now + deadline, Timer::Deadline(i));

        // Self and the gateway.
        if let Some(ip) = self.self_ip.filter(|ip| plan.batch.contains(*ip)) {
            self.ensure_self(ip);
        }
        if let Some(gw) = self.gateway.filter(|ip| plan.batch.contains(*ip)) {
            let _ = self.rec(gw);
        }
        // The neighbor rows known so far.
        if plan.onlink {
            let rows: Vec<Neighbor> = self
                .last_rows
                .iter()
                .filter(|r| plan.batch.contains(r.ip))
                .copied()
                .collect();
            for r in &rows {
                self.apply_row(r);
            }
        }
        // Kick 1.
        for ip in plan.batch.hosts() {
            self.queue_ping(ip, false);
        }
        // Multicast discovery, once per scan, on the first on-link batch.
        if plan.onlink
            && self.opts.discovery
            && self.opts.names
            && !self.mcast_sent
            && self.onlink_net.is_some_and(|n| is_private(n.addr()))
        {
            self.mcast_sent = true;
            self.multicast_round();
            self.timer(now + MULTICAST2_MS * MS, Timer::Multicast);
        }
        // Routed: TCP answers prove life.
        if !plan.onlink
            && !self.opts.ports.is_empty()
            && self.plan.range.size() <= ROUTED_DISCOVERY_MAX
        {
            for ip in plan.batch.hosts() {
                if !self.is_self(ip) && !self.excluded(ip) && !self.no_probe(ip) {
                    self.queue_ports(ip, &ROUTED_DISCOVERY_PORTS);
                }
            }
        }
        // Re-probe: everything at once (once the MAC is known when a rule
        // is keyed by MAC; see `maybe_followups`).
        if !self.opts.discovery {
            for ip in plan.batch.hosts() {
                if self.rec(ip).is_some() {
                    self.maybe_followups(ip);
                }
            }
        }
    }

    fn ensure_self(&mut self, ip: Ipv4Addr) {
        let name = netbios_name(&self.computer_name);
        let mac = self.self_mac;
        let Some(r) = self.rec(ip) else {
            return;
        };
        if r.host.is_self {
            return;
        }
        r.host.mark_self();
        if let Some(m) = mac {
            r.host.set_mac(m, MacSource::Arp);
        }
        if !name.is_empty() {
            r.host.merge_name(NameSource::Nbns, &name);
        }
        self.evidence(ip);
    }

    fn multicast_round(&mut self) {
        let ssdp_to = SocketAddrV4::new(ssdp::SSDP_GROUP, ssdp::PORT);
        let mdns_to = SocketAddrV4::new(dns::MDNS_GROUP, dns::PORT);
        self.send(Cmd::Udp {
            kind: UdpKind::Ssdp,
            to: ssdp_to,
            payload: ssdp::msearch(None),
        });
        self.send(Cmd::Udp {
            kind: UdpKind::Mdns,
            to: mdns_to,
            payload: dns::services_query(0),
        });
    }

    fn fire(&mut self, t: Timer) {
        match t {
            Timer::StartCheck => {
                if self.awaiting_snapshot {
                    self.awaiting_snapshot = false;
                    self.first_snapshot();
                }
                if let Some(p) = &mut self.pacing
                    && self.now >= p.since + PACING_CAP_MS * MS
                {
                    p.ok = true;
                }
                self.try_start_batches();
            }
            Timer::Kick2(i) => {
                let Some(b) = self.batches.get(i) else {
                    return;
                };
                if b.abandoned {
                    return;
                }
                let batch = b.plan.batch;
                for ip in batch.hosts() {
                    self.queue_ping(ip, true);
                }
            }
            Timer::SweepEnd(i) => {
                let onlink = self.batches.get(i).is_some_and(|b| b.plan.onlink);
                if onlink && self.if_index != 0 && self.neighbors_ok {
                    if let Some(b) = self.batches.get_mut(i) {
                        b.sweep_pending = true;
                    }
                    // One fresh snapshot before the alive set is published.
                    if !self.poll_inflight {
                        self.request_snapshot();
                    }
                } else {
                    self.finish_sweep(i);
                }
            }
            Timer::ConfirmEnd(i) => {
                if let Some(b) = self.batches.get_mut(i) {
                    b.confirm_over = true;
                    self.work.unconf_done += b.unconfirmed;
                    b.unconfirmed = 0;
                }
                let ips: Vec<Ipv4Addr> = self
                    .hosts
                    .iter()
                    .filter(|(_, r)| r.batch == i && r.unconfirmed)
                    .map(|(ip, _)| *ip)
                    .collect();
                for ip in ips {
                    if let Some(r) = self.hosts.get_mut(&ip) {
                        r.unconfirmed = false;
                    }
                }
            }
            Timer::Deadline(i) => self.abandon(i),
            Timer::Multicast => self.multicast_round(),
            Timer::UdpRetry(ip, p) => {
                let open = self
                    .hosts
                    .get(&ip)
                    .is_some_and(|r| r.probes[p.index()] == Probe::Open);
                if open && !self.batch_abandoned(ip) {
                    self.send_name_probe(ip, p);
                    self.timer(self.now + UDP_RETRY_MS * MS, Timer::UdpDone(ip, p));
                } else {
                    self.close_probe(ip, p);
                }
            }
            Timer::UdpDone(ip, p) => self.close_probe(ip, p),
        }
    }

    /// The alive set of batch `i` is complete (SPEC.md §2.4, t = 2.0 s).
    fn finish_sweep(&mut self, i: usize) {
        let Some(b) = self.batches.get_mut(i) else {
            return;
        };
        if b.state != BState::Sweeping {
            return;
        }
        b.state = BState::Swept;
        b.sweep_pending = false;
        let plan = b.plan;
        let baseline = b.baseline.clone();
        if self.stats.alive_set_ms.is_none() {
            self.stats.alive_set_ms = Some((self.now - self.t0) / MS);
        }
        let ips: Vec<Ipv4Addr> = self
            .hosts
            .range(plan.batch.first..=plan.batch.last)
            .map(|(ip, _)| *ip)
            .collect();
        for ip in ips {
            let make_unconfirmed = self
                .hosts
                .get(&ip)
                .is_some_and(|r| r.candidate && !r.host.is_alive() && !r.lost && !r.published);
            if make_unconfirmed {
                self.make_unconfirmed(ip);
            }
            self.maybe_followups(ip);
        }
        let more_onlink = self
            .batches
            .get(self.next_batch)
            .is_some_and(|n| n.plan.onlink);
        if plan.onlink && more_onlink {
            let ok = pacing_count(&self.last_rows, &baseline) < PACING_ROWS;
            self.pacing = Some(PacingWait {
                since: self.now,
                baseline,
                ok,
            });
            self.timer(self.now + PACING_CAP_MS * MS, Timer::StartCheck);
        }
        self.try_start_batches();
    }

    fn make_unconfirmed(&mut self, ip: Ipv4Addr) {
        let Some(r) = self.hosts.get_mut(&ip) else {
            return;
        };
        r.host.merge_state(HostState::Unconfirmed);
        r.unconfirmed = true;
        let b = r.batch;
        self.work.unconf_total += 1;
        // An excluded host gets no traffic from us, so its cached entry
        // never moves to Delay / Probe: waiting for it would only hold the
        // confirm window open until its end (seen on the real LAN).
        let excluded = self.excluded(ip);
        if let Some(bt) = self.batches.get_mut(b) {
            if bt.confirm_over || excluded {
                // Too late for the window: stays Unconfirmed.
                if let Some(r) = self.hosts.get_mut(&ip) {
                    r.unconfirmed = false;
                }
                self.work.unconf_done += 1;
            } else {
                bt.unconfirmed += 1;
            }
        }
        self.touch(ip);
    }

    /// An unconfirmed host stopped being unconfirmed (alive or lost).
    fn resolve_unconfirmed(&mut self, ip: Ipv4Addr) {
        let Some(r) = self.hosts.get_mut(&ip) else {
            return;
        };
        if !r.unconfirmed {
            return;
        }
        r.unconfirmed = false;
        let b = r.batch;
        self.work.unconf_done += 1;
        if let Some(bt) = self.batches.get_mut(b) {
            bt.unconfirmed = bt.unconfirmed.saturating_sub(1);
        }
    }

    /// The hard deadline of batch `i`: drop its queued and outstanding work.
    fn abandon(&mut self, i: usize) {
        let Some(b) = self.batches.get_mut(i) else {
            return;
        };
        b.abandoned = true;
        b.confirm_over = true;
        if b.state == BState::Sweeping {
            b.state = BState::Swept;
        }
        let batch = b.plan.batch;
        self.work.unconf_done += b.unconfirmed;
        b.unconfirmed = 0;
        let inb = |ip: &Ipv4Addr| batch.contains(*ip);
        self.ping_q.retain(|ip| !inb(ip));
        let before = self.tcp_q.len();
        self.tcp_q.retain(|(ip, _)| !inb(ip));
        self.work.tcp_done += (before - self.tcp_q.len()) as u32;
        let before = self.ptr_q.len();
        self.ptr_q.retain(|ip| !inb(ip));
        self.work.names_done += (before - self.ptr_q.len()) as u32;
        let before = self.http_q.len();
        self.http_q.retain(|j| !inb(&j.ip));
        self.work.http_done += (before - self.http_q.len()) as u32;
        let toks: Vec<u64> = self
            .outstanding
            .iter()
            .filter(|(_, p)| inb(&p.ip))
            .map(|(t, _)| *t)
            .collect();
        for t in toks {
            if let Some(p) = self.outstanding.remove(&t) {
                self.complete(p);
                self.abandoned_work = true;
            }
        }
        let ips: Vec<Ipv4Addr> = self
            .hosts
            .range(batch.first..=batch.last)
            .map(|(ip, _)| *ip)
            .collect();
        for ip in ips {
            if let Some(r) = self.hosts.get_mut(&ip) {
                r.ping_queued = false;
                r.unconfirmed = false;
            }
            for p in [NameProto::Nbns, NameProto::Mdns, NameProto::Ssdp] {
                self.close_probe(ip, p);
            }
        }
    }

    // -- evidence and follow-ups ----------------------------------------------

    /// Called after evidence was merged into `ip`'s host.
    fn evidence(&mut self, ip: Ipv4Addr) {
        let Some(r) = self.hosts.get_mut(&ip) else {
            return;
        };
        if !r.host.is_alive() {
            return;
        }
        r.lost = false;
        let newly = !r.alive_counted;
        r.alive_counted = true;
        if newly {
            self.alive += 1;
        }
        self.resolve_unconfirmed(ip);
        self.touch(ip);
        self.maybe_followups(ip);
    }

    /// Something about a published host changed.
    fn changed(&mut self, ip: Ipv4Addr) {
        if self.hosts.get(&ip).is_some_and(|r| r.published) {
            self.touch(ip);
        }
    }

    fn lose(&mut self, ip: Ipv4Addr) {
        self.resolve_unconfirmed(ip);
        let Some(r) = self.hosts.get_mut(&ip) else {
            return;
        };
        r.lost = true;
        r.host.state = HostState::NoResponse;
        self.touch(ip);
    }

    fn maybe_followups(&mut self, ip: Ipv4Addr) {
        // Re-probe ("discovery" off) probes every address of the range,
        // alive or not.
        let reprobe = !self.opts.discovery;
        let Some(r) = self.hosts.get(&ip) else {
            return;
        };
        let alive = r.host.is_alive();
        if r.followups
            || r.lost
            || !(reprobe || alive || r.unconfirmed || r.host.state == HostState::Unconfirmed)
        {
            return;
        }
        let mac_known = r.host.mac_from_arp || self.arp_mac.contains_key(&ip);
        let Some(b) = self.batches.get(r.batch) else {
            return;
        };
        if b.state == BState::Pending || b.abandoned || self.excluded(ip) {
            return;
        }
        let ready = if !b.plan.onlink || mac_known || self.is_self(ip) {
            true
        } else if reprobe {
            // At once, unless a MAC-keyed exclude or "Don't probe" rule
            // has to wait for ARP; an address that never resolved by the
            // sweep's end is not there (nothing to probe).
            !self.mac_rules() || (b.state == BState::Swept && alive)
        } else {
            b.state == BState::Swept
        };
        if !ready {
            return;
        }
        if let Some(r) = self.hosts.get_mut(&ip) {
            r.followups = true;
        }
        if self.no_probe(ip) {
            return;
        }
        self.start_followups(ip);
    }

    fn start_followups(&mut self, ip: Ipv4Addr) {
        let lan = self.lan_ok(ip);
        let me = self.is_self(ip);
        if self.opts.names && !me {
            self.open_probe(ip, NameProto::Nbns);
            if lan {
                self.open_probe(ip, NameProto::Mdns);
                self.open_probe(ip, NameProto::Ssdp);
            }
        }
        if self.opts.names && self.opts.dns && !self.plan.dns_servers.is_empty() {
            self.ptr_q.push_back(ip);
            self.work.names_total += 1;
        }
        if !self.opts.ports.is_empty() {
            let ports = self.opts.ports.clone();
            self.queue_ports(ip, &ports);
        }
        // Titles of ports already found open, descriptions already seen.
        let open: Vec<u16> = self
            .hosts
            .get(&ip)
            .map(|r| r.host.open_ports().collect())
            .unwrap_or_default();
        for p in open {
            self.maybe_title(ip, p);
        }
        self.queue_locations(ip);
    }

    fn queue_ports(&mut self, ip: Ipv4Addr, ports: &[u16]) {
        let Some(r) = self.rec(ip) else {
            return;
        };
        let mut added = Vec::new();
        for &p in ports {
            if !r.ports.contains(&p) {
                r.ports.push(p);
                added.push(p);
            }
        }
        for p in added {
            self.tcp_q.push_back((ip, p));
            self.work.tcp_total += 1;
        }
    }

    fn maybe_title(&mut self, ip: Ipv4Addr, port: u16) {
        if !self.opts.http || !self.lan_ok(ip) || self.no_probe(ip) || self.excluded(ip) {
            return;
        }
        let Some(tls) = http_probe(port) else {
            return;
        };
        let Some(r) = self.hosts.get_mut(&ip) else {
            return;
        };
        if !r.followups || r.titles.contains(&(port, tls)) {
            return;
        }
        r.titles.push((port, tls));
        self.http_q.push_back(HttpJob {
            ip,
            port,
            tls,
            path: "/".to_string(),
            desc: false,
        });
        self.work.http_total += 1;
    }

    /// Queues the device descriptions of `ip` once its follow-ups started.
    fn queue_locations(&mut self, ip: Ipv4Addr) {
        if !self.opts.http || self.no_probe(ip) || self.excluded(ip) {
            return;
        }
        let Some(r) = self.hosts.get_mut(&ip) else {
            return;
        };
        if !r.followups {
            return;
        }
        let new: Vec<Location> = r.locations.iter().skip(r.fetched).cloned().collect();
        r.fetched = r.locations.len();
        for loc in new {
            self.http_q.push_back(HttpJob {
                ip,
                port: loc.port,
                tls: false,
                path: loc.path,
                desc: true,
            });
            self.work.http_total += 1;
        }
    }

    fn open_probe(&mut self, ip: Ipv4Addr, p: NameProto) {
        let Some(r) = self.hosts.get_mut(&ip) else {
            return;
        };
        if r.probes[p.index()] != Probe::Idle {
            return;
        }
        r.probes[p.index()] = Probe::Open;
        self.udp_open += 1;
        self.work.names_total += 1;
        self.send_name_probe(ip, p);
        let (wait, t) = match p {
            NameProto::Ssdp => (SSDP_WAIT_MS, Timer::UdpDone(ip, p)),
            _ => (UDP_RETRY_MS, Timer::UdpRetry(ip, p)),
        };
        self.timer(self.now + wait * MS, t);
    }

    fn close_probe(&mut self, ip: Ipv4Addr, p: NameProto) {
        let Some(r) = self.hosts.get_mut(&ip) else {
            return;
        };
        if r.probes[p.index()] == Probe::Open {
            r.probes[p.index()] = Probe::Closed;
            self.udp_open = self.udp_open.saturating_sub(1);
            self.work.names_done += 1;
        }
    }

    fn send_name_probe(&mut self, ip: Ipv4Addr, p: NameProto) {
        let cmd = match p {
            NameProto::Nbns => {
                let txid = (self.token() & 0xFFFF) as u16;
                Cmd::Udp {
                    kind: UdpKind::Nbns,
                    to: SocketAddrV4::new(ip, nbstat::PORT),
                    payload: nbstat::request(txid).to_vec(),
                }
            }
            NameProto::Mdns => Cmd::Udp {
                kind: UdpKind::Mdns,
                to: SocketAddrV4::new(ip, dns::PORT),
                payload: dns::reverse_ptr_query(ip, 0),
            },
            NameProto::Ssdp => {
                let to = SocketAddrV4::new(ip, ssdp::PORT);
                Cmd::Udp {
                    kind: UdpKind::Ssdp,
                    to,
                    payload: ssdp::msearch(Some(to)),
                }
            }
        };
        self.send(cmd);
    }

    // -- replies --------------------------------------------------------------

    fn handle(&mut self, r: Reply) {
        match r {
            Reply::Echo(e) => {
                if self.take(e.token).is_none() {
                    return;
                }
                match e.status {
                    EchoStatus::Ok => {
                        if let Some(r) = self.rec(e.ip) {
                            r.host.merge_echo(e.rtt_ms as f32, Some(e.ttl));
                            self.evidence(e.ip);
                        }
                    }
                    EchoStatus::Other(11006) => {
                        self.stats.echo_no_answer += 1;
                        self.add_note(Note::NeighborCacheFull);
                    }
                    _ => self.stats.echo_no_answer += 1,
                }
            }
            Reply::Neighbors { if_index, rows } => {
                if if_index == self.if_index {
                    self.process_rows(rows);
                }
            }
            Reply::Udp(u) => self.handle_udp(u),
            Reply::Tcp(t) => {
                if self.take(t.token).is_some() {
                    self.handle_tcp(t);
                }
            }
            Reply::Ptr(p) => {
                if self.take(p.token).is_some() {
                    self.handle_ptr(p);
                }
            }
            Reply::Http(h) => {
                if let Some(p) = self.take(h.token) {
                    self.handle_http(h, p.kind == PendKind::Desc);
                }
            }
            Reply::Note(n) => self.add_note(n),
        }
    }

    fn first_snapshot(&mut self) {
        let onlink_any = self.batches.iter().any(|b| b.plan.onlink);
        if let Some(known) = &self.known
            && let Some(ident) = self.identity(onlink_any)
        {
            self.known_net = known.network_for(&ident).cloned();
        }
        if let Some(net) = &self.known_net {
            for d in net.devices.iter().filter(|d| d.no_probe) {
                match d.key {
                    DeviceKey::Mac(m) => {
                        self.no_probe_macs.insert(m);
                        self.no_probe_last.insert(d.last_ip);
                    }
                    DeviceKey::MacIp(_, ip) | DeviceKey::Ip(ip) => {
                        self.no_probe_ips.insert(ip);
                    }
                }
            }
        }
    }

    fn identity(&self, onlink_any: bool) -> Option<NetworkIdentity> {
        let net = self.plan.network.as_ref()?;
        if !onlink_any {
            // A routed range must not merge into the local network's
            // entry (same gateway MAC), so it is identified by itself.
            return Some(NetworkIdentity {
                subnet: self.plan.range.covering_net(),
                gateway_ip: None,
                gateway_mac: None,
                dns_suffix: None,
            });
        }
        let gateway_mac = net.gateway.and_then(|g| self.arp_mac.get(&g).copied());
        Some(NetworkIdentity {
            subnet: net.net,
            gateway_ip: net.gateway,
            gateway_mac,
            dns_suffix: (!net.dns_suffix.is_empty()).then(|| net.dns_suffix.clone()),
        })
    }

    fn process_rows(&mut self, rows: Result<Vec<Neighbor>, std::io::ErrorKind>) {
        self.poll_inflight = false;
        let rows = match rows {
            Ok(rows) => rows,
            Err(_) => {
                self.neighbors_ok = false;
                self.add_note(Note::NeighborTableUnavailable);
                self.after_snapshot();
                return;
            }
        };
        let rows: Vec<Neighbor> = rows
            .into_iter()
            .filter(|r| r.if_index == self.if_index)
            .collect();
        for r in &rows {
            if let Some(m) = r.mac {
                let mac = Mac(m);
                if !mac.is_device() {
                    continue;
                }
                self.arp_mac.insert(r.ip, mac);
                if self.opts.exclude.contains_mac(mac) && self.excl_dyn.insert(r.ip) {
                    self.drop_work_for(r.ip);
                }
            }
        }
        self.last_rows = rows;
        if let Some(p) = &mut self.pacing
            && pacing_count(&self.last_rows, &p.baseline) < PACING_ROWS
        {
            p.ok = true;
        }
        let rows: Vec<Neighbor> = self
            .last_rows
            .iter()
            .filter(|r| {
                self.plan.range.contains_host(r.ip)
                    && self.batch_of(r.ip).is_some_and(|b| {
                        self.batch_started(b) && self.batches.get(b).is_some_and(|x| x.plan.onlink)
                    })
            })
            .copied()
            .collect();
        for r in &rows {
            self.apply_row(r);
        }
        self.after_snapshot();
    }

    /// Work that waits for a snapshot: batch 0, sweep ends, pacing.
    fn after_snapshot(&mut self) {
        if self.awaiting_snapshot {
            self.awaiting_snapshot = false;
            self.first_snapshot();
        }
        let pending: Vec<usize> = self
            .batches
            .iter()
            .enumerate()
            .filter(|(_, b)| b.sweep_pending)
            .map(|(i, _)| i)
            .collect();
        for i in pending {
            self.finish_sweep(i);
        }
        self.try_start_batches();
    }

    fn drop_work_for(&mut self, ip: Ipv4Addr) {
        self.ping_q.retain(|x| *x != ip);
        let before = self.tcp_q.len();
        self.tcp_q.retain(|(x, _)| *x != ip);
        self.work.tcp_done += (before - self.tcp_q.len()) as u32;
        let before = self.ptr_q.len();
        self.ptr_q.retain(|x| *x != ip);
        self.work.names_done += (before - self.ptr_q.len()) as u32;
        let before = self.http_q.len();
        self.http_q.retain(|j| j.ip != ip);
        self.work.http_done += (before - self.http_q.len()) as u32;
        if let Some(r) = self.hosts.get_mut(&ip) {
            r.ping_queued = false;
        }
        for p in [NameProto::Nbns, NameProto::Mdns, NameProto::Ssdp] {
            self.close_probe(ip, p);
        }
    }

    fn apply_row(&mut self, row: &Neighbor) {
        let ip = row.ip;
        let swept = self
            .batch_of(ip)
            .and_then(|b| self.batches.get(b))
            .is_some_and(|b| b.state == BState::Swept);
        let mac = row.mac.map(Mac).filter(|m| m.is_device());
        let Some(r) = self.rec(ip) else {
            return;
        };
        match row.state {
            NeighborState::Reachable => {
                if let Some(m) = mac {
                    r.host.merge_neighbor(Some(m), true);
                    self.evidence(ip);
                }
            }
            NeighborState::Stale
            | NeighborState::Delay
            | NeighborState::Probe
            | NeighborState::Permanent => {
                let Some(m) = mac else {
                    return;
                };
                if r.lost {
                    return;
                }
                let before = r.host.mac;
                r.host.set_mac(m, MacSource::Arp);
                r.candidate = true;
                let changed = before != r.host.mac;
                let late = swept && !r.published && !r.host.is_alive();
                if late {
                    self.make_unconfirmed(ip);
                } else if changed {
                    self.changed(ip);
                }
                self.maybe_followups(ip);
            }
            NeighborState::Unreachable => {
                if r.host.is_alive() || r.lost {
                    return;
                }
                if r.published && swept {
                    self.lose(ip);
                } else {
                    r.candidate = false;
                }
            }
            NeighborState::Incomplete | NeighborState::Other(_) => {}
        }
    }

    fn handle_udp(&mut self, u: UdpReply) {
        let src = *u.from.ip();
        if !self.plan.range.contains_host(src) {
            self.stats.udp_ignored += 1;
            return;
        }
        let proto = match u.kind {
            UdpKind::Nbns => NameProto::Nbns,
            UdpKind::Mdns => NameProto::Mdns,
            UdpKind::Ssdp => NameProto::Ssdp,
            _ => {
                self.stats.udp_ignored += 1;
                return;
            }
        };
        if self.rec(src).is_none() {
            self.stats.udp_ignored += 1;
            return;
        }
        let Some(r) = self.hosts.get_mut(&src) else {
            return;
        };
        let n = &mut r.replies[proto.index()];
        if *n >= UDP_REPLIES_PER_HOST {
            self.stats.udp_ignored += 1;
            return;
        }
        *n += 1;
        match proto {
            NameProto::Nbns => {
                let Ok(nb) = nbstat::parse(&u.bytes) else {
                    return;
                };
                r.host.merge_nbstat(&nb);
                self.close_probe(src, NameProto::Nbns);
                self.evidence(src);
            }
            NameProto::Mdns => {
                let Ok(msg) = dns::parse(&u.bytes) else {
                    return;
                };
                if !msg.is_response() {
                    return;
                }
                let services: Vec<String> = msg
                    .ptr_targets(dns::SERVICES_NAME)
                    .map(str::to_string)
                    .collect();
                let rev = dns::reverse_name(src);
                let name = msg.ptr_targets(&rev).next().map(str::to_string);
                if !services.is_empty() {
                    self.stats.multicast_replies += 1;
                }
                r.host.merge_udp_alive();
                r.host.merge_mdns_services(&services);
                if let Some(n) = &name {
                    r.host.merge_name(NameSource::Mdns, n);
                    self.close_probe(src, NameProto::Mdns);
                }
                self.evidence(src);
            }
            NameProto::Ssdp => {
                let Ok(resp) = ssdp::parse_response(&u.bytes) else {
                    return;
                };
                let unicast = r.probes[NameProto::Ssdp.index()] == Probe::Open;
                r.host.merge_udp_alive();
                if !unicast {
                    self.stats.multicast_replies += 1;
                }
                let may_fetch = self.opts.http && !self.excluded(src) && !self.no_probe(src);
                if let (Some(url), Some(net)) = (resp.location.as_deref(), self.onlink_net)
                    && may_fetch
                    && let Ok(loc) = ssdp::validate_location(url, src, net)
                    && let Some(r) = self.hosts.get_mut(&src)
                    && !r.locations.contains(&loc)
                    && self.descs_total < MAX_DESCRIPTIONS
                {
                    r.locations.push(loc);
                    self.descs_total += 1;
                }
                self.close_probe(src, NameProto::Ssdp);
                self.evidence(src);
                self.queue_locations(src);
            }
        }
    }

    fn handle_tcp(&mut self, t: TcpResult) {
        let state = match t.state {
            TcpState::Open => PortState::Open,
            TcpState::Closed => PortState::Closed,
            TcpState::Unreachable => PortState::Unreachable,
            TcpState::Filtered => PortState::Filtered,
            TcpState::Error(_) => {
                self.stats.tcp_errors += 1;
                return;
            }
        };
        let Some(r) = self.rec(t.ip) else {
            return;
        };
        r.host.merge_port(t.port, state, Some(t.rtt_ms));
        if state.proves_alive() {
            self.evidence(t.ip);
        } else {
            self.changed(t.ip);
        }
        if state == PortState::Open {
            self.maybe_title(t.ip, t.port);
        }
    }

    fn handle_ptr(&mut self, p: PtrResult) {
        if p.status != 0 {
            return;
        }
        let Some(name) = p.name else {
            return;
        };
        let Some(r) = self.rec(p.ip) else {
            return;
        };
        r.host.merge_name(NameSource::Dns, &name);
        self.changed(p.ip);
    }

    fn handle_http(&mut self, h: HttpReply, desc: bool) {
        let Ok(bytes) = h.result else {
            return;
        };
        let Ok(resp) = http::parse_response(&bytes) else {
            return;
        };
        let Some(r) = self.rec(h.ip) else {
            return;
        };
        if desc {
            if resp.head.status != 200 {
                return;
            }
            let d = ssdp::parse_description(&resp.body);
            if d.is_empty() {
                return;
            }
            r.host.merge_upnp(&UpnpInfo::from(d));
        } else {
            r.host.merge_http(HttpInfo {
                port: h.port,
                tls: h.tls,
                status: resp.head.status,
                title: http::title(&resp.body, resp.head.content_type()),
                server: resp.head.server().map(str::to_string),
            });
        }
        self.changed(h.ip);
    }

    // -- events ---------------------------------------------------------------

    fn emit(&self, ev: ScanEvent) {
        self.sink.emit(self.now.saturating_sub(self.t0), ev);
    }

    fn add_note(&mut self, n: Note) {
        if !self.notes.contains(&n) {
            self.notes.push(n.clone());
            self.emit(ScanEvent::Note(n));
        }
    }

    /// Publishes `ip` (`HostFound`) or schedules a coalesced `HostUpdated`.
    fn touch(&mut self, ip: Ipv4Addr) {
        let now = self.now;
        let Some(r) = self.hosts.get_mut(&ip) else {
            return;
        };
        if !r.published {
            r.published = true;
            r.last_emit = now;
            r.dirty = false;
            let h = self.snapshot(ip);
            if let Some(r) = self.hosts.get_mut(&ip) {
                r.last_sent = Some(h.clone());
            }
            self.emit(ScanEvent::HostFound(h));
        } else if r.dirty {
            // Already waiting for its slot.
        } else if now >= r.last_emit + HOST_EVENT_GAP_US {
            self.emit_update(ip);
        } else {
            r.dirty = true;
            let at = r.last_emit + HOST_EVENT_GAP_US;
            self.dirty.insert((at, ip));
        }
        self.retouch_shared();
    }

    fn flush_hosts(&mut self) {
        while let Some(&(at, ip)) = self.dirty.first() {
            if at > self.now {
                break;
            }
            self.dirty.remove(&(at, ip));
            if let Some(r) = self.hosts.get_mut(&ip) {
                r.dirty = false;
                self.emit_update(ip);
            }
        }
        self.retouch_shared();
    }

    /// Emits `HostUpdated` with the host's snapshot unless it equals the
    /// last one emitted.
    fn emit_update(&mut self, ip: Ipv4Addr) {
        let h = self.snapshot(ip);
        let now = self.now;
        let Some(r) = self.hosts.get_mut(&ip) else {
            return;
        };
        if r.last_sent.as_ref() == Some(&h) {
            return;
        }
        r.last_emit = now;
        r.last_sent = Some(h.clone());
        self.emit(ScanEvent::HostUpdated(h));
    }

    /// Hosts whose shared-MAC status changed get an update too.
    fn retouch_shared(&mut self) {
        while let Some(ip) = self.retouch.pop() {
            self.touch(ip);
        }
    }

    /// The host as published: shared MAC from the live count, classified.
    fn snapshot(&mut self, ip: Ipv4Addr) -> Host {
        self.sync_mac(ip);
        let Some(r) = self.hosts.get_mut(&ip) else {
            return Host::new(ip);
        };
        let shared = r
            .counted_mac
            .and_then(|m| self.mac_count.get(&m))
            .is_some_and(|&c| c > 1);
        r.host.shared_mac = shared;
        r.host.kind = classify(&r.host, vendor_of(r.host.mac));
        r.host.clone()
    }

    /// Keeps `mac_count` equal to the MACs of the published, not lost
    /// hosts; queues the other holders of a MAC whose sharing changed.
    fn sync_mac(&mut self, ip: Ipv4Addr) {
        let Some(r) = self.hosts.get_mut(&ip) else {
            return;
        };
        let want = if r.published && !r.lost {
            r.host.mac
        } else {
            None
        };
        if want == r.counted_mac {
            return;
        }
        let old = r.counted_mac;
        r.counted_mac = want;
        let mut flips = Vec::new();
        if let Some(m) = old
            && let Some(c) = self.mac_count.get_mut(&m)
        {
            *c = c.saturating_sub(1);
            if *c == 1 {
                flips.push(m);
            }
        }
        if let Some(m) = want {
            let c = self.mac_count.entry(m).or_insert(0);
            *c += 1;
            if *c == 2 {
                flips.push(m);
            }
        }
        for m in flips {
            let others: Vec<Ipv4Addr> = self
                .hosts
                .iter()
                .filter(|(o, r)| **o != ip && r.counted_mac == Some(m))
                .map(|(o, _)| *o)
                .collect();
            self.retouch.extend(others);
        }
    }

    fn progress(&mut self) {
        let p = self.compute_progress();
        let key = (p.phase, p.batch, p.done, p.total, p.alive);
        if self.progress_key == Some(key) {
            self.progress_pending = false;
            return;
        }
        if let Some(at) = self.progress_at
            && self.now < at + PROGRESS_GAP_US
        {
            self.progress_pending = true;
            return;
        }
        self.progress_at = Some(self.now);
        self.progress_key = Some(key);
        self.progress_pending = false;
        self.emit(ScanEvent::Progress(p));
    }

    fn compute_progress(&self) -> Progress {
        let started = self.next_batch;
        let sweeping = self.batches.iter().any(|b| b.state == BState::Sweeping);
        let tcp_left = !self.tcp_q.is_empty() || self.tcp_inflight > 0;
        let names_left = self.udp_open > 0 || !self.ptr_q.is_empty() || self.ptr_inflight > 0;
        let http_left =
            !self.http_q.is_empty() || self.titles_inflight > 0 || self.descs_inflight > 0;
        let confirm_left = self.batches.iter().any(|b| !b.done());
        let w = self.work;
        let (phase, done, total) = if started == 0 {
            (Phase::Preparing, 0, self.plan.addresses)
        } else if sweeping || started < self.batches.len() {
            let sweep = u64::from(self.opts.sweep_ms.max(1)) * MS;
            let mut done = 0u64;
            for b in &self.batches {
                let len = u64::from(b.plan.batch.len());
                done += match b.state {
                    BState::Pending => 0,
                    BState::Swept => len,
                    BState::Sweeping => len * (self.now - b.start).min(sweep) / sweep,
                };
            }
            (
                Phase::Sweep,
                u32::try_from(done).unwrap_or(u32::MAX),
                self.plan.addresses,
            )
        } else if tcp_left {
            (Phase::Ports, w.tcp_done, w.tcp_total)
        } else if names_left {
            (Phase::Names, w.names_done, w.names_total)
        } else if http_left {
            (Phase::Http, w.http_done, w.http_total)
        } else if confirm_left {
            (Phase::Confirm, w.unconf_done, w.unconf_total)
        } else {
            (Phase::Finishing, self.plan.addresses, self.plan.addresses)
        };
        Progress {
            phase,
            batch: u32::try_from(started).unwrap_or(u32::MAX),
            batches: u32::try_from(self.batches.len()).unwrap_or(u32::MAX),
            done,
            total,
            alive: self.alive,
            elapsed_ms: (self.now - self.t0) / MS,
        }
    }

    // -- the end --------------------------------------------------------------

    fn finish(&mut self, cancelled: bool) -> ScanSummary {
        self.now = self.b.now_us().max(self.now);
        let busy = !self.outstanding.is_empty()
            || !self.ping_q.is_empty()
            || !self.tcp_q.is_empty()
            || !self.ptr_q.is_empty()
            || !self.http_q.is_empty();
        if cancelled || busy || self.abandoned_work {
            self.b.submit(Cmd::CancelAll);
        }
        let mut hosts: Vec<Host> = self
            .hosts
            .values()
            .filter(|r| r.published && !r.lost)
            .map(|r| r.host.clone())
            .collect();
        mark_shared_macs(&mut hosts);
        for h in &mut hosts {
            h.kind = classify(h, vendor_of(h.mac));
        }
        let onlink_any = self.batches.iter().any(|b| b.plan.onlink);
        if !cancelled {
            let wifi = self
                .plan
                .network
                .as_ref()
                .is_some_and(|n| n.medium == Medium::Wifi);
            let alive: Vec<&Host> = hosts.iter().filter(|h| h.is_alive()).collect();
            if wifi
                && onlink_any
                && self.plan.addresses > 16
                && !alive.is_empty()
                && alive.iter().all(|h| h.is_self || h.is_gateway)
            {
                self.add_note(Note::WifiIsolationSuspected);
            }
            if self.mcast_sent && self.stats.multicast_replies == 0 {
                self.add_note(Note::NoMulticastReplies);
            }
        }
        let identity = self.identity(onlink_any);
        let mut offline = Vec::new();
        if let Some(net) = &self.known_net {
            let alive: Vec<Host> = hosts.iter().filter(|h| h.is_alive()).cloned().collect();
            for d in net.offline(&alive) {
                if !self.plan.range.contains_host(d.last_ip)
                    || hosts.iter().any(|h| h.ip == d.last_ip)
                {
                    continue;
                }
                let mut h = Host::new(d.last_ip);
                if let Some(m) = d.mac {
                    h.set_mac(m, MacSource::Arp);
                }
                h.merge_state(HostState::OfflineKnown);
                h.kind = d.kind;
                offline.push(h);
            }
            offline.sort_by_key(|h| h.ip);
            offline.dedup_by_key(|h| h.ip);
        }
        let mut stats = self.stats.clone();
        for h in &hosts {
            use lanring_core::host::AliveBy;
            let a = h.alive_by;
            stats.alive_arp += u32::from(a.contains(AliveBy::ARP));
            stats.alive_icmp += u32::from(a.contains(AliveBy::ICMP));
            stats.alive_tcp += u32::from(a.contains(AliveBy::TCP));
            stats.alive_udp += u32::from(a.contains(AliveBy::UDP));
            stats.unconfirmed += u32::from(h.state == HostState::Unconfirmed);
            stats.names_nbns += u32::from(h.names.nbns.is_some());
            stats.names_mdns += u32::from(h.names.mdns.is_some());
            stats.names_dns += u32::from(h.names.dns.is_some());
            stats.names_ssdp += u32::from(h.names.ssdp.is_some());
            stats.named += u32::from(h.display_name(None).is_some());
        }
        let summary = ScanSummary {
            cancelled,
            elapsed_ms: (self.now - self.t0) / MS,
            alive: u32::try_from(hosts.iter().filter(|h| h.is_alive()).count()).unwrap_or(u32::MAX),
            per_source: stats,
            hosts,
            offline,
            notes: self.notes.clone(),
            identity,
            known_network: self.known_net.as_ref().map(|n| n.id.clone()),
            range: self.plan.range,
            link: self.plan.link,
            network: self.plan.network.clone(),
        };
        self.emit(ScanEvent::Done(Box::new(summary.clone())));
        summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Neighbor;

    fn row(ip: [u8; 4], state: NeighborState) -> Neighbor {
        Neighbor {
            ip: Ipv4Addr::from(ip),
            mac: None,
            state,
            if_index: 7,
            is_router: false,
            is_unreachable: state == NeighborState::Unreachable,
        }
    }

    #[test]
    fn pacing_counts_incomplete_and_new_unreachable_only() {
        let old = Ipv4Addr::new(192, 168, 77, 9);
        let baseline: HashSet<Ipv4Addr> = [old].into_iter().collect();
        let rows = vec![
            row([192, 168, 77, 9], NeighborState::Unreachable),
            row([192, 168, 77, 10], NeighborState::Unreachable),
            row([192, 168, 77, 11], NeighborState::Incomplete),
            row([192, 168, 77, 12], NeighborState::Reachable),
            row([192, 168, 77, 13], NeighborState::Stale),
        ];
        assert_eq!(pacing_count(&rows, &baseline), 2);
        assert_eq!(pacing_count(&rows, &HashSet::new()), 3);
    }

    #[test]
    fn netbios_form() {
        assert_eq!(netbios_name("Demo-PC"), "DEMO-PC");
        assert_eq!(netbios_name("a-very-long-computer-name"), "A-VERY-LONG-COM");
        assert_eq!(netbios_name(""), "");
    }

    #[test]
    fn eta_grows_with_batches() {
        assert!(eta_ms(1, 0) < eta_ms(4, 0));
        assert!(eta_ms(0, 4) < eta_ms(0, 8));
        assert_eq!(eta_ms(0, 0), 5000);
    }
}
