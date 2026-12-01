//! A simulated network with virtual time (SPEC.md §1.3): the backend of
//! the engine tests and of the GUI's `--demo`.
//!
//! [`SimNetwork`] holds one adapter and a set of [`SimHost`]s, each a
//! `lanring_core::synth::HostProfile` (which probes it answers, how fast)
//! plus its neighbor-cache entry at the start. [`SimNetwork::demo`] builds
//! it from `core::synth::demo_network`. [`SimBackend`] answers every
//! [`Cmd`] from that model and records it ([`SimBackend::cmd_log`]), so
//! tests can assert what was sent to whom.
//!
//! # Model
//!
//! * **Neighbor table.** Entries move like Windows' (the timings are
//!   [`SimOptions`]): a unicast packet to an address without an entry (or
//!   with an `Unreachable` one) creates an `Incomplete` entry that becomes
//!   `Reachable` after the host's `arp_delay_ms`, or `Unreachable` after
//!   `incomplete_ms` (1.5 s) when nobody is there. A packet to a `Stale`
//!   entry uses the cached MAC (it reaches a present host at once) and
//!   moves the entry to `Delay`, then `Probe` after `delay_ms` (5 s), then
//!   `Reachable` (present) or `Unreachable` after `probe_ms` (3 s, so a
//!   gone device stays unconfirmed at 7 s, as on Windows). `Unreachable`
//!   rows persist. At most `cache_capacity` entries (1024): the oldest
//!   `Unreachable` one is evicted, and an echo that finds the cache full
//!   fails with `IP_NO_RESOURCES` (11006).
//! * **ICMP.** A present host with `icmp` answers after ARP + its RTT; a
//!   failed resolution gives `DestUnreachable` when it fails before the
//!   timeout, else `TimedOut`; an echo to an address whose entry is
//!   already `Unreachable` completes with `DestUnreachable` after 3 ms (the
//!   early completion measured in M1).
//! * **UDP.** Multicast SSDP M-SEARCH: three responses per SSDP device
//!   (plus `flood` extra ones); mDNS `_services` query: one PTR response
//!   per device with services; unicast NBSTAT, mDNS reverse PTR and SSDP
//!   to hosts that have such answers, after `udp_delay_ms`.
//! * **TCP / HTTP / PTR** from the profile: open ports answer after
//!   `tcp_rtt_ms`, others RST (`rst_closed`) or nothing (`Filtered`);
//!   titles and the SSDP description at its `LOCATION`; PTR only when the
//!   query goes to one of the network's DNS servers.
//!
//! # Time
//!
//! [`Pacing::Instant`] (tests): [`Backend::next`] jumps the virtual clock
//! to the next reply or the deadline, so a 7 s scan takes milliseconds.
//! [`Pacing::RealTime`] (`--demo`): the virtual clock follows the wall
//! clock times `speed`, so the GUI sees the scan animate (speed 2 runs the
//! demo /24 in about 3 s).

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use lanring_core::host::PortState;
use lanring_core::proto::dns;
use lanring_core::synth::{HostProfile, NeighborEntry, Rng, demo_network};
use lanring_core::{Ipv4Net, Mac};

use crate::backend::{
    Adapter, Backend, Cmd, EchoReply, EchoStatus, HttpReply, Medium, Neighbor, NeighborState,
    PtrResult, Reply, TcpResult, TcpState, UdpKind, UdpReply,
};

/// The interface index of the simulated adapter.
pub const SIM_IF_INDEX: u32 = 7;
/// The LUID of the simulated adapter.
pub const SIM_LUID: u64 = 0x0006_0000_0000_0007;

/// How virtual time moves.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Pacing {
    /// Jump to the next event (tests).
    Instant,
    /// Follow the wall clock, `speed` virtual seconds per second (demo).
    RealTime {
        /// Virtual seconds per wall second (> 0).
        speed: f64,
    },
}

/// Timings and switches of the simulator.
#[derive(Clone, Debug, PartialEq)]
pub struct SimOptions {
    /// How time moves.
    pub pacing: Pacing,
    /// `Stale` → `Delay` lasts this long before unicast probes.
    pub delay_ms: u64,
    /// `Probe` → `Unreachable` for a device that is gone.
    pub probe_ms: u64,
    /// `Incomplete` → `Unreachable` when nobody answers ARP.
    pub incomplete_ms: u64,
    /// Most entries in the neighbor cache. Windows' real limit is not
    /// measured yet (SPEC.md §7 item 7); the default 1024 never fills
    /// during a /22 sweep, tests that want `IP_NO_RESOURCES` set less.
    pub cache_capacity: usize,
    /// Neighbor snapshots fail (no table at all).
    pub neighbors_fail: bool,
}

impl Default for SimOptions {
    fn default() -> Self {
        SimOptions {
            pacing: Pacing::Instant,
            delay_ms: 5000,
            probe_ms: 3000,
            incomplete_ms: 1500,
            cache_capacity: 1024,
            neighbors_fail: false,
        }
    }
}

/// One simulated device.
#[derive(Clone, Debug, PartialEq)]
pub struct SimHost {
    /// What it answers.
    pub profile: HostProfile,
    /// Its neighbor-cache entry before the scan (`None` = no entry).
    pub cached: Option<NeighborState>,
    /// Extra SSDP responses it sends to every M-SEARCH (a flood).
    pub flood: u32,
}

impl SimHost {
    /// A host without a cached entry.
    pub fn new(profile: HostProfile) -> SimHost {
        SimHost {
            profile,
            cached: None,
            flood: 0,
        }
    }
}

/// A simulated network: the adapter and its hosts.
#[derive(Clone, Debug, PartialEq)]
pub struct SimNetwork {
    /// The adapter `Backend::adapters` reports (on-link prefix, gateway,
    /// DNS).
    pub adapter: Adapter,
    /// More adapters (reported after `adapter`).
    pub other_adapters: Vec<Adapter>,
    /// This PC's name.
    pub computer_name: String,
    /// The hosts by IP. Hosts outside the adapter's prefix are routed (no
    /// neighbor entries, no ARP).
    pub hosts: BTreeMap<Ipv4Addr, SimHost>,
    /// Addresses with an old `Unreachable` entry before the scan.
    pub unreachable: Vec<Ipv4Addr>,
    /// The DNS servers that answer PTR queries.
    pub dns_servers: Vec<Ipv4Addr>,
}

impl SimNetwork {
    /// The demo network of `core::synth::demo_network(seed, wide)`: the
    /// gateway has a `Reachable` entry, the demo's stale device a `Stale`
    /// one, and about a quarter of the other devices (chosen by the seed)
    /// a `Stale` one, so ICMP-dropping ones go through the confirm window.
    pub fn demo(seed: u64, wide: bool) -> SimNetwork {
        let net = demo_network(seed, wide);
        let a = &net.adapter;
        let adapter = Adapter {
            luid: SIM_LUID,
            if_index: SIM_IF_INDEX,
            friendly_name: a.name.clone(),
            description: "Simulated Ethernet adapter".into(),
            mac: Some(a.mac.bytes()),
            oper_up: true,
            if_type: 6,
            medium: Medium::Ethernet,
            tunnel: false,
            hardware: true,
            connector_present: true,
            broadcast_access: true,
            metric: 25,
            mtu: 1500,
            link_speed_bps: 1_000_000_000,
            ipv4: vec![(a.ip, a.prefix)],
            gateways: vec![a.gateway_ip],
            dns: a.dns.clone(),
            dns_suffix: a.dns_suffix.clone(),
            dhcp_server: Some(a.gateway_ip),
        };
        let mut rng = Rng::new(seed ^ 0x5EED_CAC4E);
        let mut hosts = BTreeMap::new();
        for p in net.profiles {
            let cached = if p.is_self {
                None
            } else if p.is_gateway {
                Some(NeighborState::Reachable)
            } else if p.neighbor == NeighborEntry::Stale || rng.chance(0.25) {
                Some(NeighborState::Stale)
            } else {
                None
            };
            hosts.insert(
                p.ip,
                SimHost {
                    profile: p,
                    cached,
                    flood: 0,
                },
            );
        }
        SimNetwork {
            dns_servers: a.dns.clone(),
            computer_name: a.computer_name.clone(),
            adapter,
            other_adapters: Vec::new(),
            hosts,
            unreachable: Vec::new(),
        }
    }

    /// The adapter's on-link prefix.
    pub fn subnet(&self) -> Option<Ipv4Net> {
        self.adapter
            .ipv4
            .first()
            .map(|&(ip, p)| Ipv4Net::new(ip, p))
    }

    /// This PC's address.
    pub fn self_ip(&self) -> Option<Ipv4Addr> {
        self.adapter.ipv4.first().map(|&(ip, _)| ip)
    }

    /// The host at `ip`.
    pub fn host(&self, ip: Ipv4Addr) -> Option<&SimHost> {
        self.hosts.get(&ip)
    }

    /// The host at `ip`, mutable.
    pub fn host_mut(&mut self, ip: Ipv4Addr) -> Option<&mut SimHost> {
        self.hosts.get_mut(&ip)
    }

    /// Adds or replaces a host.
    pub fn insert(&mut self, host: SimHost) {
        self.hosts.insert(host.profile.ip, host);
    }

    /// Removes a host (the device left the network).
    pub fn remove(&mut self, ip: Ipv4Addr) -> Option<SimHost> {
        self.hosts.remove(&ip)
    }

    /// The present hosts (not the demo's stale entry).
    pub fn present(&self) -> impl Iterator<Item = &SimHost> {
        self.hosts.values().filter(|h| h.profile.present())
    }
}

/// One recorded command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoggedCmd {
    /// Virtual time of the submit.
    pub at_us: u64,
    /// The command.
    pub cmd: Cmd,
}

#[derive(Clone, Debug)]
struct Entry {
    mac: Option<Mac>,
    state: NeighborState,
    /// Future transitions, ascending.
    changes: Vec<(u64, NeighborState)>,
    /// When the entry last became `Unreachable` (eviction order).
    since: u64,
}

impl Entry {
    fn settle(&mut self, now: u64) {
        while let Some(&(at, s)) = self.changes.first() {
            if at > now {
                break;
            }
            self.state = s;
            self.since = at;
            self.changes.remove(0);
        }
    }

    /// When the pending resolution ends and how.
    fn pending_end(&self) -> Option<(u64, NeighborState)> {
        self.changes.last().copied()
    }
}

/// How a unicast packet fares at the link layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Link {
    /// Delivered at this time (host present, MAC known or resolved).
    At(u64),
    /// Resolution fails at this time.
    FailsAt(u64),
    /// The entry was already `Unreachable` (echo completes at once).
    FailsEarly,
    /// The neighbor cache is full.
    Full,
    /// Sent to a cached MAC nobody answers, or to nothing (routed).
    Lost,
}

struct State {
    now: u64,
    net: SimNetwork,
    queue: BTreeMap<(u64, u64), Reply>,
    seq: u64,
    table: BTreeMap<Ipv4Addr, Entry>,
    log: Vec<LoggedCmd>,
    woken: bool,
}

/// The simulator backend. See the module docs.
pub struct SimBackend {
    state: Mutex<State>,
    cv: Condvar,
    opts: SimOptions,
    wall0: Instant,
}

impl std::fmt::Debug for SimBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimBackend")
            .field("opts", &self.opts)
            .finish_non_exhaustive()
    }
}

const MS: u64 = 1000;

fn us(ms: f32) -> u64 {
    if ms.is_finite() && ms > 0.0 {
        (f64::from(ms) * 1000.0) as u64
    } else {
        0
    }
}

impl SimBackend {
    /// A simulator over `net`.
    pub fn new(net: SimNetwork, opts: SimOptions) -> SimBackend {
        let mut table = BTreeMap::new();
        let subnet = net.subnet();
        for h in net.hosts.values() {
            let p = &h.profile;
            if p.is_self || !subnet.is_some_and(|s| s.contains(p.ip)) {
                continue;
            }
            if let Some(state) = h.cached {
                table.insert(
                    p.ip,
                    Entry {
                        mac: Some(p.mac),
                        state,
                        changes: Vec::new(),
                        since: 0,
                    },
                );
            }
        }
        for &ip in &net.unreachable {
            table.entry(ip).or_insert(Entry {
                mac: None,
                state: NeighborState::Unreachable,
                changes: Vec::new(),
                since: 0,
            });
        }
        SimBackend {
            state: Mutex::new(State {
                now: 0,
                net,
                queue: BTreeMap::new(),
                seq: 0,
                table,
                log: Vec::new(),
                woken: false,
            }),
            cv: Condvar::new(),
            opts,
            wall0: Instant::now(),
        }
    }

    /// The demo network with instant virtual time (tests).
    pub fn demo(seed: u64, wide: bool) -> SimBackend {
        SimBackend::new(SimNetwork::demo(seed, wide), SimOptions::default())
    }

    /// The demo network on a scaled wall clock (the GUI's `--demo`).
    pub fn demo_realtime(seed: u64, wide: bool, speed: f64) -> SimBackend {
        SimBackend::new(
            SimNetwork::demo(seed, wide),
            SimOptions {
                pacing: Pacing::RealTime {
                    speed: if speed.is_finite() && speed > 0.0 {
                        speed
                    } else {
                        1.0
                    },
                },
                ..SimOptions::default()
            },
        )
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Every command submitted so far, in order.
    pub fn cmd_log(&self) -> Vec<LoggedCmd> {
        self.lock().log.clone()
    }

    /// A copy of the simulated network.
    pub fn network(&self) -> SimNetwork {
        self.lock().net.clone()
    }

    /// Changes the network between scans (a device joins or leaves).
    pub fn with_network(&self, f: impl FnOnce(&mut SimNetwork)) {
        let mut st = self.lock();
        f(&mut st.net);
    }

    /// The neighbor table at the current virtual time (every row).
    pub fn neighbor_rows(&self) -> Vec<Neighbor> {
        let mut st = self.lock();
        let now = self.vnow(&st);
        st.rows(now)
    }

    fn vnow(&self, st: &State) -> u64 {
        match self.opts.pacing {
            Pacing::Instant => st.now,
            Pacing::RealTime { speed } => {
                let wall = self.wall0.elapsed().as_secs_f64();
                ((wall * speed * 1e6) as u64).max(st.now)
            }
        }
    }
}

impl State {
    fn push(&mut self, at: u64, r: Reply) {
        self.seq += 1;
        self.queue.insert((at, self.seq), r);
    }

    fn subnet(&self) -> Option<Ipv4Net> {
        self.net.subnet()
    }

    fn is_self(&self, ip: Ipv4Addr) -> bool {
        self.net.self_ip() == Some(ip)
    }

    fn rows(&mut self, now: u64) -> Vec<Neighbor> {
        let mut out: Vec<Neighbor> = Vec::new();
        for (ip, e) in self.table.iter_mut() {
            e.settle(now);
            let resolved = matches!(
                e.state,
                NeighborState::Reachable
                    | NeighborState::Stale
                    | NeighborState::Delay
                    | NeighborState::Probe
                    | NeighborState::Permanent
            );
            out.push(Neighbor {
                ip: *ip,
                mac: e.mac.filter(|_| resolved).map(Mac::bytes),
                state: e.state,
                if_index: SIM_IF_INDEX,
                is_router: false,
                is_unreachable: e.state == NeighborState::Unreachable,
            });
        }
        // Windows' permanent multicast / broadcast rows.
        let mut perm = vec![
            Ipv4Addr::new(224, 0, 0, 22),
            Ipv4Addr::new(224, 0, 0, 251),
            Ipv4Addr::new(239, 255, 255, 250),
        ];
        if let Some(b) = self.subnet().and_then(|s| s.broadcast()) {
            perm.push(b);
        }
        for ip in perm {
            out.push(Neighbor {
                ip,
                mac: None,
                state: NeighborState::Permanent,
                if_index: SIM_IF_INDEX,
                is_router: false,
                is_unreachable: false,
            });
        }
        out
    }

    /// The link layer for a unicast packet to `ip` sent at `t`.
    fn link(&mut self, ip: Ipv4Addr, t: u64, opts: &SimOptions) -> Link {
        if self.is_self(ip) {
            return Link::At(t);
        }
        let host = self.net.hosts.get(&ip);
        let present = host.is_some_and(|h| h.profile.present());
        let arp_us = host.map_or(0, |h| us(h.profile.arp_delay_ms));
        if !self.subnet().is_some_and(|s| s.contains(ip)) {
            return if present { Link::At(t) } else { Link::Lost };
        }
        if let Some(e) = self.table.get_mut(&ip) {
            e.settle(t);
            match e.state {
                NeighborState::Reachable | NeighborState::Permanent => {
                    return if present { Link::At(t) } else { Link::Lost };
                }
                NeighborState::Stale => {
                    let probe = t + opts.delay_ms * MS;
                    e.state = NeighborState::Delay;
                    e.changes = vec![(probe, NeighborState::Probe)];
                    if present {
                        e.changes.push((probe + arp_us, NeighborState::Reachable));
                    } else {
                        e.changes
                            .push((probe + opts.probe_ms * MS, NeighborState::Unreachable));
                    }
                    return if present { Link::At(t) } else { Link::Lost };
                }
                NeighborState::Delay | NeighborState::Probe => {
                    return if present { Link::At(t) } else { Link::Lost };
                }
                NeighborState::Incomplete => {
                    return match e.pending_end() {
                        Some((at, NeighborState::Reachable)) => Link::At(at),
                        Some((at, _)) => Link::FailsAt(at),
                        None => Link::Lost,
                    };
                }
                NeighborState::Unreachable => {
                    e.state = NeighborState::Incomplete;
                    if present {
                        e.mac = host.map(|h| h.profile.mac);
                        e.changes = vec![(t + arp_us, NeighborState::Reachable)];
                        return Link::At(t + arp_us);
                    }
                    e.changes = vec![(t + opts.incomplete_ms * MS, NeighborState::Unreachable)];
                    return Link::FailsEarly;
                }
                NeighborState::Other(_) => return Link::Lost,
            }
        }
        // A new entry: make room first.
        let used = self.table.len();
        if used >= opts.cache_capacity {
            let victim = self
                .table
                .iter_mut()
                .filter_map(|(ip, e)| {
                    e.settle(t);
                    (e.state == NeighborState::Unreachable).then_some((e.since, *ip))
                })
                .min();
            match victim {
                Some((_, v)) => {
                    self.table.remove(&v);
                }
                None => return Link::Full,
            }
        }
        let (changes, link) = if present {
            (
                vec![(t + arp_us, NeighborState::Reachable)],
                Link::At(t + arp_us),
            )
        } else {
            let at = t + opts.incomplete_ms * MS;
            (vec![(at, NeighborState::Unreachable)], Link::FailsAt(at))
        };
        self.table.insert(
            ip,
            Entry {
                mac: host.map(|h| h.profile.mac),
                state: NeighborState::Incomplete,
                changes,
                since: t,
            },
        );
        link
    }

    fn submit(&mut self, cmd: Cmd, t: u64, opts: &SimOptions) {
        self.log.push(LoggedCmd {
            at_us: t,
            cmd: cmd.clone(),
        });
        match cmd {
            Cmd::Begin { .. } => {}
            Cmd::CancelAll => {
                let keys: Vec<(u64, u64)> = self
                    .queue
                    .iter()
                    .filter(|(_, r)| matches!(r, Reply::Tcp(_) | Reply::Http(_) | Reply::Ptr(_)))
                    .map(|(k, _)| *k)
                    .collect();
                for k in keys {
                    if let Some(Reply::Ptr(p)) = self.queue.remove(&k) {
                        self.push(
                            t,
                            Reply::Ptr(PtrResult {
                                name: None,
                                status: lanring_win::dns::STATUS_CANCELLED,
                                ..p
                            }),
                        );
                    }
                }
            }
            Cmd::Neighbors { if_index } => {
                let rows = if opts.neighbors_fail {
                    Err(io::ErrorKind::Other)
                } else {
                    Ok(self.rows(t))
                };
                self.push(t, Reply::Neighbors { if_index, rows });
            }
            Cmd::Ping {
                ip,
                timeout_ms,
                token,
            } => self.ping(ip, timeout_ms, token, t, opts),
            Cmd::Udp { kind, to, payload } => self.udp(kind, to, &payload, t, opts),
            Cmd::Tcp {
                ip,
                port,
                timeout_ms,
                token,
            } => self.tcp(ip, port, timeout_ms, token, t, opts),
            Cmd::Ptr {
                ip,
                servers,
                timeout_ms,
                token,
            } => {
                let answers = servers.iter().any(|s| self.net.dns_servers.contains(s));
                let r = if answers {
                    let name = self
                        .net
                        .hosts
                        .get(&ip)
                        .and_then(|h| h.profile.ptr_name.clone());
                    let status = if name.is_some() { 0 } else { 9003 };
                    (
                        t + 2 * MS,
                        PtrResult {
                            ip,
                            token,
                            name,
                            status,
                        },
                    )
                } else {
                    (
                        t + u64::from(timeout_ms) * MS,
                        PtrResult {
                            ip,
                            token,
                            name: None,
                            status: lanring_win::dns::STATUS_TIMEOUT,
                        },
                    )
                };
                self.push(r.0, Reply::Ptr(r.1));
            }
            Cmd::Http {
                ip,
                port,
                tls,
                path,
                total_ms,
                token,
                ..
            } => self.http(ip, port, tls, &path, total_ms, token, t, opts),
        }
    }

    fn ping(&mut self, ip: Ipv4Addr, timeout_ms: u32, token: u64, t: u64, opts: &SimOptions) {
        let timeout = u64::from(timeout_ms) * MS;
        let link = self.link(ip, t, opts);
        let host = self.net.hosts.get(&ip).map(|h| &h.profile);
        let reply = |status, at: u64, rtt: u32, ttl: u8| {
            (
                at,
                EchoReply {
                    ip,
                    token,
                    status,
                    rtt_ms: rtt,
                    ttl,
                },
            )
        };
        let (at, r) = match (link, host) {
            (Link::At(d), Some(p)) if p.icmp && p.present() => {
                let rtt = us(p.rtt_ms);
                let at = d + rtt;
                if at - t > timeout {
                    reply(EchoStatus::TimedOut, t + timeout, 0, 0)
                } else {
                    let ms = u32::try_from((at - t) / MS).unwrap_or(u32::MAX);
                    reply(EchoStatus::Ok, at, ms, p.ttl)
                }
            }
            (Link::FailsAt(f), _) if f - t < timeout => reply(EchoStatus::DestUnreachable, f, 0, 0),
            (Link::FailsEarly, _) => reply(EchoStatus::DestUnreachable, t + 3 * MS, 0, 0),
            (Link::Full, _) => reply(EchoStatus::Other(11006), t, 0, 0),
            _ => reply(EchoStatus::TimedOut, t + timeout, 0, 0),
        };
        self.push(at, Reply::Echo(r));
    }

    fn tcp(
        &mut self,
        ip: Ipv4Addr,
        port: u16,
        timeout_ms: u32,
        token: u64,
        t: u64,
        opts: &SimOptions,
    ) {
        let timeout = u64::from(timeout_ms) * MS;
        let link = self.link(ip, t, opts);
        let host = self.net.hosts.get(&ip).map(|h| &h.profile);
        let (at, state) = match (link, host) {
            (Link::At(d), Some(p)) if p.present() => match p.port_state(port) {
                PortState::Open => (d + us(p.tcp_rtt_ms), TcpState::Open),
                PortState::Closed => (d + us(p.tcp_rtt_ms), TcpState::Closed),
                PortState::Unreachable => (d + us(p.tcp_rtt_ms), TcpState::Unreachable),
                PortState::Filtered => (t + timeout, TcpState::Filtered),
            },
            (Link::FailsAt(f), _) if f - t < timeout => (f, TcpState::Unreachable),
            (Link::Full, _) => (t, TcpState::Error(10055)),
            _ => (t + timeout, TcpState::Filtered),
        };
        let (at, state) = if at - t > timeout {
            (t + timeout, TcpState::Filtered)
        } else {
            (at, state)
        };
        self.push(
            at,
            Reply::Tcp(TcpResult {
                ip,
                port,
                token,
                state,
                rtt_ms: (at - t) as f32 / 1000.0,
            }),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn http(
        &mut self,
        ip: Ipv4Addr,
        port: u16,
        tls: bool,
        path: &str,
        total_ms: u32,
        token: u64,
        t: u64,
        opts: &SimOptions,
    ) {
        let total = u64::from(total_ms) * MS;
        let link = self.link(ip, t, opts);
        let host = self.net.hosts.get(&ip).map(|h| &h.profile);
        let (at, result) = match (link, host) {
            (Link::At(d), Some(p)) if p.present() => {
                let rtt = us(p.tcp_rtt_ms).max(MS);
                let desc = p.ssdp.as_ref().filter(|s| s.port == port && s.path == path);
                if let Some(s) = desc {
                    (d + 3 * rtt, Ok(description_response(s)))
                } else if p.port_state(port) == PortState::Open
                    || p.ssdp.as_ref().is_some_and(|s| s.port == port)
                {
                    match p.http.iter().find(|h| h.port == port && path == "/") {
                        Some(h) => (d + 3 * rtt, Ok(title_response(h))),
                        None => (d + 3 * rtt, Ok(not_found())),
                    }
                } else if p.port_state(port) == PortState::Closed {
                    (d + rtt, Err(io::ErrorKind::ConnectionRefused))
                } else {
                    (t + total, Err(io::ErrorKind::TimedOut))
                }
            }
            _ => (t + total, Err(io::ErrorKind::TimedOut)),
        };
        let at = at.min(t + total);
        self.push(
            at,
            Reply::Http(HttpReply {
                ip,
                port,
                tls,
                token,
                result,
            }),
        );
    }

    fn udp(&mut self, kind: UdpKind, to: SocketAddrV4, payload: &[u8], t: u64, opts: &SimOptions) {
        let dst = *to.ip();
        let subnet = self.subnet();
        if dst.is_multicast() {
            let mut out: Vec<(u64, SocketAddrV4, Vec<u8>)> = Vec::new();
            for h in self.net.hosts.values() {
                let p = &h.profile;
                if p.is_self || !p.present() || !subnet.is_some_and(|s| s.contains(p.ip)) {
                    continue;
                }
                let at = t + us(p.udp_delay_ms);
                match kind {
                    UdpKind::Ssdp if payload.starts_with(b"M-SEARCH") => {
                        if let Some(s) = &p.ssdp {
                            let n = 3 + h.flood;
                            for i in 0..n {
                                out.push((
                                    at + u64::from(i) * 500,
                                    SocketAddrV4::new(p.ip, 1900),
                                    ssdp_response(p, s, i),
                                ));
                            }
                        }
                    }
                    UdpKind::Mdns
                        if !p.mdns_services.is_empty() && asks(payload, dns::SERVICES_NAME) =>
                    {
                        let answers: Vec<(String, String)> = p
                            .mdns_services
                            .iter()
                            .map(|s| (dns::SERVICES_NAME.to_string(), format!("{s}.local")))
                            .collect();
                        out.push((at, SocketAddrV4::new(p.ip, 5353), dns_response(&answers)));
                    }
                    _ => {}
                }
            }
            for (at, from, bytes) in out {
                self.push(at, Reply::Udp(UdpReply { from, kind, bytes }));
            }
            return;
        }
        let link = self.link(dst, t, opts);
        let Link::At(d) = link else {
            return;
        };
        let Some(h) = self.net.hosts.get(&dst) else {
            return;
        };
        let p = &h.profile;
        if !p.present() || p.is_self {
            // NetBT does not answer the PC itself (M1).
            return;
        }
        let at = d + us(p.udp_delay_ms);
        let reply = match (kind, to.port()) {
            (UdpKind::Nbns, 137) => p.nbstat.as_ref().map(|nb| {
                let txid = payload
                    .first()
                    .zip(payload.get(1))
                    .map_or(0, |(a, b)| u16::from_be_bytes([*a, *b]));
                nbstat_response(txid, nb)
            }),
            (UdpKind::Mdns, 5353) => {
                let rev = dns::reverse_name(dst);
                match (&p.mdns_name, asks(payload, &rev)) {
                    (Some(n), true) => Some(dns_response(&[(rev, n.clone())])),
                    _ => None,
                }
            }
            (UdpKind::Ssdp, 1900) if payload.starts_with(b"M-SEARCH") => {
                p.ssdp.as_ref().map(|s| ssdp_response(p, s, 0))
            }
            _ => None,
        };
        if let Some(bytes) = reply {
            self.push(
                at,
                Reply::Udp(UdpReply {
                    from: SocketAddrV4::new(dst, to.port()),
                    kind,
                    bytes,
                }),
            );
        }
    }
}

/// Whether a DNS query asks for `name`.
fn asks(payload: &[u8], name: &str) -> bool {
    dns::parse(payload).is_ok_and(|m| {
        m.questions
            .iter()
            .any(|q| q.name.eq_ignore_ascii_case(name.trim_end_matches('.')))
    })
}

fn encode_name(name: &str, out: &mut Vec<u8>) {
    for label in name.trim_end_matches('.').split('.') {
        let l = label.as_bytes();
        let n = l.len().min(63);
        out.push(n as u8);
        out.extend_from_slice(l.get(..n).unwrap_or_default());
    }
    out.push(0);
}

/// An mDNS response with PTR answers `(owner, target)`.
fn dns_response(answers: &[(String, String)]) -> Vec<u8> {
    let mut v = vec![0, 0, 0x84, 0x00, 0, 0];
    v.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    v.extend_from_slice(&[0, 0, 0, 0]);
    for (owner, target) in answers {
        encode_name(owner, &mut v);
        v.extend_from_slice(&dns::TYPE_PTR.to_be_bytes());
        v.extend_from_slice(&dns::CLASS_IN.to_be_bytes());
        v.extend_from_slice(&120u32.to_be_bytes());
        let mut rdata = Vec::new();
        encode_name(target, &mut rdata);
        v.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        v.extend_from_slice(&rdata);
    }
    v
}

/// An NBSTAT response (RFC 1002 §4.2.18) with the host and group names.
fn nbstat_response(txid: u16, nb: &lanring_core::synth::NbstatAnswer) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&txid.to_be_bytes());
    v.extend_from_slice(&[0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]);
    v.push(0x20);
    let mut star = [0u8; 16];
    if let Some(first) = star.first_mut() {
        *first = b'*';
    }
    for b in star {
        v.push(b'A' + (b >> 4));
        v.push(b'A' + (b & 0x0F));
    }
    v.push(0);
    v.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0]);
    let mut entries: Vec<(&str, u8, bool)> = vec![(nb.name.as_str(), 0x00, false)];
    if let Some(g) = &nb.group {
        entries.push((g.as_str(), 0x00, true));
    }
    entries.push((nb.name.as_str(), 0x20, false));
    let mut rdata = vec![entries.len() as u8];
    for (name, suffix, group) in entries {
        let mut n = [b' '; 15];
        for (d, s) in n.iter_mut().zip(name.bytes()) {
            *d = s;
        }
        rdata.extend_from_slice(&n);
        rdata.push(suffix);
        rdata.extend_from_slice(&(if group { 0x8400u16 } else { 0x0400 }).to_be_bytes());
    }
    rdata.extend_from_slice(&nb.unit_id.bytes());
    rdata.extend_from_slice(&[0u8; 40]);
    v.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    v.extend_from_slice(&rdata);
    v
}

/// One SSDP search response (`i` picks the search target).
fn ssdp_response(p: &HostProfile, s: &lanring_core::synth::SsdpAnswer, i: u32) -> Vec<u8> {
    let st = match i % 3 {
        0 => "upnp:rootdevice".to_string(),
        1 => format!("uuid:demo-{}", u32::from(p.ip)),
        _ => s
            .upnp
            .device_type
            .clone()
            .unwrap_or_else(|| "upnp:rootdevice".into()),
    };
    let loc = format!("http://{}:{}{}", p.ip, s.port, s.path);
    format!(
        "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: {loc}\r\nSERVER: {}\r\nST: {st}\r\nUSN: uuid:demo-{}::{st}\r\n\r\n",
        s.server,
        u32::from(p.ip)
    )
    .into_bytes()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn description_response(s: &lanring_core::synth::SsdpAnswer) -> Vec<u8> {
    let u = &s.upnp;
    let field = |tag: &str, v: &Option<String>| {
        v.as_deref()
            .map(|v| format!("<{tag}>{}</{tag}>", xml_escape(v)))
            .unwrap_or_default()
    };
    let body = format!(
        "<?xml version=\"1.0\"?>\n<root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device>{}{}{}{}{}</device></root>\n",
        field("deviceType", &u.device_type),
        field("friendlyName", &u.friendly_name),
        field("manufacturer", &u.manufacturer),
        field("modelName", &u.model_name),
        field("modelNumber", &u.model_number),
    );
    format!(
        "HTTP/1.0 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn title_response(h: &lanring_core::host::HttpInfo) -> Vec<u8> {
    let title = h.title.as_deref().map(xml_escape).unwrap_or_default();
    let server = h.server.as_deref().unwrap_or("demo");
    format!(
        "HTTP/1.0 {} OK\r\nServer: {server}\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><head><title>{title}</title></head><body></body></html>",
        h.status
    )
    .into_bytes()
}

fn not_found() -> Vec<u8> {
    b"HTTP/1.0 404 Not Found\r\nContent-Type: text/html\r\n\r\n<html><body>404</body></html>"
        .to_vec()
}

impl Backend for SimBackend {
    fn now_us(&self) -> u64 {
        let st = self.lock();
        self.vnow(&st)
    }

    fn adapters(&self) -> io::Result<Vec<Adapter>> {
        let st = self.lock();
        let mut v = vec![st.net.adapter.clone()];
        v.extend(st.net.other_adapters.iter().cloned());
        Ok(v)
    }

    fn computer_name(&self) -> String {
        self.lock().net.computer_name.clone()
    }

    fn submit(&self, cmd: Cmd) {
        let mut st = self.lock();
        let t = self.vnow(&st);
        st.now = t;
        st.submit(cmd, t, &self.opts);
        drop(st);
        self.cv.notify_all();
    }

    fn next(&self, deadline_us: u64) -> Option<Reply> {
        let mut st = self.lock();
        loop {
            let now = self.vnow(&st);
            st.now = now;
            if st.woken {
                st.woken = false;
                return None;
            }
            let first = st.queue.keys().next().copied();
            match self.opts.pacing {
                Pacing::Instant => {
                    return match first {
                        Some(k) if k.0 <= deadline_us => {
                            st.now = st.now.max(k.0);
                            st.queue.remove(&k)
                        }
                        _ => {
                            st.now = st.now.max(deadline_us);
                            None
                        }
                    };
                }
                Pacing::RealTime { speed } => {
                    if let Some(k) = first
                        && k.0 <= now
                    {
                        return st.queue.remove(&k);
                    }
                    if deadline_us <= now {
                        return None;
                    }
                    let until = first.map_or(deadline_us, |k| k.0.min(deadline_us));
                    let wait_us = ((until - now) as f64 / speed).ceil() as u64;
                    let wait = Duration::from_micros(wait_us.clamp(100, 200_000));
                    st = match self.cv.wait_timeout(st, wait) {
                        Ok((g, _)) => g,
                        Err(e) => e.into_inner().0,
                    };
                }
            }
        }
    }

    fn wake(&self) {
        self.lock().woken = true;
        self.cv.notify_all();
    }
}

/// The IPs a command log sent unicast packets of any kind to (the
/// addresses each command's packets went to, multicast groups left out).
pub fn unicast_recipients(log: &[LoggedCmd]) -> HashSet<Ipv4Addr> {
    log.iter()
        .flat_map(|c| c.cmd.recipients())
        .filter(|ip| !ip.is_multicast())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_network_is_deterministic() {
        assert_eq!(SimNetwork::demo(7, false), SimNetwork::demo(7, false));
        let n = SimNetwork::demo(7, false);
        assert!(n.hosts.len() >= 30);
        let gw = n.adapter.gateways[0];
        assert_eq!(
            n.host(gw).and_then(|h| h.cached),
            Some(NeighborState::Reachable)
        );
    }

    #[test]
    fn arp_resolution_and_failure() {
        let sim = SimBackend::demo(1, false);
        let net = sim.network();
        let present = net
            .present()
            .find(|h| !h.profile.is_self && h.cached.is_none() && h.profile.icmp)
            .map(|h| h.profile.ip)
            .unwrap();
        let mut dead = Ipv4Addr::new(192, 168, 77, 250);
        while net.hosts.contains_key(&dead) {
            dead = Ipv4Addr::from(u32::from(dead) - 1);
        }
        sim.submit(Cmd::Ping {
            ip: present,
            timeout_ms: 1000,
            token: 1,
        });
        sim.submit(Cmd::Ping {
            ip: dead,
            timeout_ms: 1000,
            token: 2,
        });
        let mut got = Vec::new();
        while let Some(r) = sim.next(5_000_000) {
            got.push(r);
        }
        let echo = |tok| {
            got.iter().find_map(|r| match r {
                Reply::Echo(e) if e.token == tok => Some(*e),
                _ => None,
            })
        };
        assert_eq!(echo(1).unwrap().status, EchoStatus::Ok);
        assert_eq!(echo(2).unwrap().status, EchoStatus::TimedOut);
        let rows = sim.neighbor_rows();
        let st = |ip| rows.iter().find(|r| r.ip == ip).map(|r| r.state);
        assert_eq!(st(present), Some(NeighborState::Reachable));
        assert_eq!(st(dead), Some(NeighborState::Unreachable));
        // A second echo to the Unreachable entry completes early.
        sim.submit(Cmd::Ping {
            ip: dead,
            timeout_ms: 2000,
            token: 3,
        });
        let t0 = sim.now_us();
        let r = sim.next(t0 + 10_000_000).unwrap();
        assert!(matches!(r, Reply::Echo(e) if e.status == EchoStatus::DestUnreachable));
        assert_eq!(sim.now_us() - t0, 3000);
    }
}
