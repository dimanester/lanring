//! The on-link timeline of SPEC.md §2.4 on the simulator (virtual time).

mod common;

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::sync::Arc;

use lanring_core::host::HostState;
use lanring_core::synth::HostProfile;
use lanring_engine::backend::{Cmd, NeighborState, UdpKind};
use lanring_engine::sim::{SimBackend, SimHost, SimNetwork, SimOptions};
use lanring_engine::{Note, Phase, ScanEvent, ScanOptions, ScanRequest};

use common::{alive_at, ms, run};

fn pings_at(log: &[lanring_engine::sim::LoggedCmd]) -> Vec<(u64, Ipv4Addr)> {
    log.iter()
        .filter_map(|c| match c.cmd {
            Cmd::Ping { ip, .. } => Some((c.at_us / 1000, ip)),
            _ => None,
        })
        .collect()
}

/// A present, ICMP-dropping device that answers nothing but ARP, with a
/// cached Stale entry: only the Delay -> Probe -> Reachable path finds it.
fn arp_only_stale(base: &HostProfile, ip: Ipv4Addr, last: u8) -> SimHost {
    let mut p = base.clone();
    p.ip = ip;
    p.mac = lanring_core::Mac([0x02, 0x51, 0x4D, 0, 0, last]);
    p.vendor = None;
    p.is_self = false;
    p.is_gateway = false;
    p.neighbor = lanring_core::synth::NeighborEntry::Reachable;
    p.icmp = false;
    p.nbstat = None;
    p.mdns_name = None;
    p.mdns_services.clear();
    p.ptr_name = None;
    p.ssdp = None;
    p.open_ports.clear();
    p.rst_closed = false;
    p.http.clear();
    SimHost {
        profile: p,
        cached: Some(NeighborState::Stale),
        flood: 0,
    }
}

fn free_ip(net: &SimNetwork, from: u8) -> Ipv4Addr {
    (from..=254)
        .map(|o| Ipv4Addr::new(192, 168, 77, o))
        .find(|ip| !net.hosts.contains_key(ip) && ip.octets()[3] != 251)
        .expect("a free address")
}

#[test]
fn alive_set_is_published_at_two_seconds() {
    let sim = common::demo(42);
    let net = sim.network();
    let (s, events) = run(&sim, ScanRequest::default());
    assert!(!s.cancelled);
    assert_eq!(s.per_source.alive_set_ms, Some(2000));

    // Every present device that can be found by ARP or ICMP during the
    // sweep is alive by 2.0 s: all of them except ICMP-dropping ones whose
    // entry was cached Stale (their echo goes to the cached MAC, no ARP).
    let expect: BTreeSet<Ipv4Addr> = net
        .present()
        .filter(|h| !(h.cached == Some(NeighborState::Stale) && !h.profile.icmp))
        .map(|h| h.profile.ip)
        .collect();
    let by_sweep: BTreeSet<Ipv4Addr> = expect
        .iter()
        .copied()
        .filter(|ip| alive_at(&events, *ip).is_some_and(|t| t <= 2000))
        .collect();
    assert_eq!(by_sweep, expect);

    // The rest of the cached ones are published Unconfirmed at 2.0 s.
    let unconfirmed: Vec<(u64, Ipv4Addr)> = events
        .iter()
        .filter_map(|e| match &e.event {
            ScanEvent::HostFound(h) if h.state == HostState::Unconfirmed => Some((ms(e), h.ip)),
            _ => None,
        })
        .collect();
    assert!(!unconfirmed.is_empty());
    assert!(unconfirmed.iter().all(|(t, _)| *t == 2000));

    // The Sweep phase ends with the alive set.
    let last_sweep = events
        .iter()
        .filter_map(|e| match &e.event {
            ScanEvent::Progress(p) if p.phase == Phase::Sweep => Some(ms(e)),
            _ => None,
        })
        .max()
        .unwrap();
    assert!(last_sweep <= 2000);
    // Started first, Done last.
    assert!(matches!(
        events.first().unwrap().event,
        ScanEvent::Started { .. }
    ));
    assert!(matches!(events.last().unwrap().event, ScanEvent::Done(_)));
}

#[test]
fn kicks_go_to_everyone_then_to_the_silent_ones() {
    let sim = common::demo(42);
    let net = sim.network();
    let me = net.self_ip().unwrap();
    let (s, events) = run(&sim, ScanRequest::default());
    let pings = pings_at(&sim.cmd_log());
    let kick1: BTreeSet<Ipv4Addr> = pings
        .iter()
        .filter(|(t, _)| *t == 0)
        .map(|(_, ip)| *ip)
        .collect();
    let kick2: BTreeSet<Ipv4Addr> = pings
        .iter()
        .filter(|(t, _)| *t == 1200)
        .map(|(_, ip)| *ip)
        .collect();
    // Kick 1: every host of the /24 but this PC (the gateway, alive from
    // the neighbor table already, too: the echo gives its RTT).
    assert_eq!(kick1.len(), 253);
    assert!(!kick1.contains(&me));
    assert!(kick1.contains(&net.adapter.gateways[0]));
    // Kick 2: exactly the hosts not alive at 1.2 s.
    for ip in &kick2 {
        assert!(alive_at(&events, *ip).is_none_or(|t| t > 1200), "{ip}");
    }
    for h in s.hosts.iter().filter(|h| h.is_alive()) {
        if alive_at(&events, h.ip).is_some_and(|t| t <= 1200) {
            assert!(!kick2.contains(&h.ip), "{} was alive", h.ip);
        }
    }
    assert!(kick2.len() > 200);
    // No other echo times.
    assert!(pings.iter().all(|(t, _)| *t == 0 || *t == 1200));
    // The gateway got its RTT from the echo.
    let gw = s.hosts.iter().find(|h| h.is_gateway).unwrap();
    assert!(gw.rtt_icmp);
}

#[test]
fn early_icmp_completion_is_no_evidence() {
    // An address with an old Unreachable row: the echo comes back
    // DestUnreachable after 3 ms. That proves nothing.
    let sim = common::custom(42, false, |net| {
        let ip = free_ip(net, 200);
        net.unreachable.push(ip);
    });
    let ghost = sim.network().unreachable[0];
    let (s, events) = run(&sim, ScanRequest::default());
    assert!(s.hosts.iter().all(|h| h.ip != ghost));
    assert!(alive_at(&events, ghost).is_none());
    assert!(s.per_source.echo_no_answer > 0);
}

#[test]
fn delay_probe_confirms_a_cached_icmp_dropping_host() {
    let mut net = SimNetwork::demo(42, false);
    let base = net.hosts.values().next().unwrap().profile.clone();
    let ip = free_ip(&net, 100);
    net.insert(arp_only_stale(&base, ip, 1));
    let sim = Arc::new(SimBackend::new(net, SimOptions::default()));
    let (s, events) = run(&sim, ScanRequest::default());
    // Unconfirmed at 2.0 s ...
    let found = events
        .iter()
        .find_map(|e| match &e.event {
            ScanEvent::HostFound(h) if h.ip == ip => Some((ms(e), h.state)),
            _ => None,
        })
        .unwrap();
    assert_eq!(found, (2000, HostState::Unconfirmed));
    // ... confirmed by the unicast ARP probe after Delay (5 s from the
    // first echo at t = 0), inside the 7 s window.
    let t = alive_at(&events, ip).unwrap();
    assert!((5000..7000).contains(&t), "confirmed at {t}");
    let h = s.hosts.iter().find(|h| h.ip == ip).unwrap();
    assert!(h.is_alive());
    assert_eq!(h.alive_by.names(), vec!["arp"]);
    // The confirm window polls every 250 ms.
    let polls: Vec<u64> = sim
        .cmd_log()
        .iter()
        .filter(|c| matches!(c.cmd, Cmd::Neighbors { .. }))
        .map(|c| c.at_us / 1000)
        .filter(|t| (2100..6900).contains(t))
        .collect();
    assert!(polls.windows(2).all(|w| w[1] - w[0] == 250), "{polls:?}");
}

#[test]
fn a_gone_device_is_dropped_or_stays_unconfirmed() {
    // Probing fails 1 s after Delay: Unreachable at 6 s, dropped in the
    // window with a NoResponse update.
    let mut net = SimNetwork::demo(42, false);
    let stale_ip = net
        .hosts
        .values()
        .find(|h| !h.profile.present())
        .map(|h| h.profile.ip)
        .unwrap();
    let opts = SimOptions {
        probe_ms: 1000,
        ..SimOptions::default()
    };
    net.hosts
        .retain(|_, h| h.profile.present() || h.profile.ip == stale_ip);
    let sim = Arc::new(SimBackend::new(net.clone(), opts));
    let (s, events) = run(&sim, ScanRequest::default());
    assert!(s.hosts.iter().all(|h| h.ip != stale_ip));
    let dropped = events.iter().find_map(|e| match &e.event {
        ScanEvent::HostUpdated(h) if h.ip == stale_ip && h.state == HostState::NoResponse => {
            Some(ms(e))
        }
        _ => None,
    });
    assert!(
        dropped.is_some_and(|t| (6000..7000).contains(&t)),
        "{dropped:?}"
    );

    // With Windows' 3 s of probes the entry is still in Probe at 7 s: the
    // device stays Unconfirmed and the scan ends at the window's end.
    let sim = Arc::new(SimBackend::new(net, SimOptions::default()));
    let (s, _) = run(&sim, ScanRequest::default());
    let h = s.hosts.iter().find(|h| h.ip == stale_ip).unwrap();
    assert_eq!(h.state, HostState::Unconfirmed);
    assert_eq!(s.elapsed_ms, 7000);
}

/// An excluded host with a cached entry is listed passively as
/// Unconfirmed, but it gets nothing from us, so its entry never moves and
/// it must not hold the confirm window open (found on the real LAN).
#[test]
fn an_excluded_cached_host_does_not_hold_the_confirm_window() {
    let mut net = SimNetwork::demo(42, false);
    let stale_ip = net
        .hosts
        .values()
        .find(|h| !h.profile.present())
        .map(|h| h.profile.ip)
        .unwrap();
    net.hosts
        .retain(|_, h| h.profile.present() || h.profile.ip == stale_ip);
    let sim = Arc::new(SimBackend::new(net, SimOptions::default()));
    let mut req = ScanRequest::default();
    req.opts.exclude.add_ip(stale_ip);
    let (s, _) = run(&sim, req);
    let h = s.hosts.iter().find(|h| h.ip == stale_ip).unwrap();
    assert_eq!(h.state, HostState::Unconfirmed);
    assert!(s.elapsed_ms < 7000, "{}", s.elapsed_ms);
    assert!(
        lanring_engine::sim::unicast_recipients(&sim.cmd_log())
            .iter()
            .all(|ip| *ip != stale_ip)
    );
}

#[test]
fn multicast_twice_neighbors_every_100_ms() {
    let sim = common::demo(42);
    let _ = run(&sim, ScanRequest::default());
    let log = sim.cmd_log();
    let mcast: Vec<(u64, UdpKind)> = log
        .iter()
        .filter_map(|c| match &c.cmd {
            Cmd::Udp { kind, to, .. } if to.ip().is_multicast() => Some((c.at_us / 1000, *kind)),
            _ => None,
        })
        .collect();
    assert_eq!(
        mcast,
        vec![
            (0, UdpKind::Ssdp),
            (0, UdpKind::Mdns),
            (500, UdpKind::Ssdp),
            (500, UdpKind::Mdns)
        ]
    );
    let polls: Vec<u64> = log
        .iter()
        .filter(|c| matches!(c.cmd, Cmd::Neighbors { .. }))
        .map(|c| c.at_us / 1000)
        .filter(|t| *t <= 2000)
        .collect();
    let want: Vec<u64> = (0..=20).map(|i| i * 100).collect();
    assert_eq!(polls, want);
    // Begin comes first, with the adapter's interface.
    assert!(matches!(log[0].cmd, Cmd::Begin { if_index: 7, .. }));
}

#[test]
fn follow_ups_names_ptr_and_self() {
    let sim = common::demo(42);
    let net = sim.network();
    let me = net.self_ip().unwrap();
    let gw = net.adapter.gateways[0];
    let (s, _) = run(&sim, ScanRequest::default());
    let log = sim.cmd_log();
    // Nothing but TCP and PTR to this PC (no echo, no NBSTAT: NetBT does
    // not answer itself).
    for c in common::cmds_to(&log, me) {
        assert!(
            matches!(c.cmd, Cmd::Tcp { .. } | Cmd::Ptr { .. }),
            "{:?}",
            c.cmd
        );
    }
    let me_host = s.hosts.iter().find(|h| h.ip == me).unwrap();
    assert!(me_host.is_self);
    assert_eq!(me_host.names.nbns.as_deref(), Some("DEMO-PC"));
    assert_eq!(me_host.mac, Some(net.host(me).unwrap().profile.mac));

    // PTR only to the adapter's (private) DNS server.
    let ptr: Vec<&Vec<Ipv4Addr>> = log
        .iter()
        .filter_map(|c| match &c.cmd {
            Cmd::Ptr { servers, .. } => Some(servers),
            _ => None,
        })
        .collect();
    assert!(!ptr.is_empty());
    assert!(ptr.iter().all(|s| s.as_slice() == [gw]));

    // NBSTAT is retried once after 600 ms when there is no answer, and not
    // retried when there is one.
    let nbstat = |ip: Ipv4Addr| -> Vec<u64> {
        log.iter()
            .filter_map(|c| match &c.cmd {
                Cmd::Udp {
                    kind: UdpKind::Nbns,
                    to,
                    ..
                } if *to.ip() == ip => Some(c.at_us / 1000),
                _ => None,
            })
            .collect()
    };
    let answering = net
        .present()
        .find(|h| h.profile.nbstat.is_some() && !h.profile.is_self)
        .unwrap()
        .profile
        .ip;
    let silent = net
        .present()
        .find(|h| h.profile.nbstat.is_none() && !h.profile.is_self && h.cached.is_none())
        .unwrap()
        .profile
        .ip;
    assert_eq!(nbstat(answering).len(), 1);
    let t = nbstat(silent);
    assert_eq!(t.len(), 2, "{t:?}");
    assert_eq!(t[1] - t[0], 600);
}

#[test]
fn public_dns_gets_no_ptr_unless_allowed() {
    let public = Ipv4Addr::new(203, 0, 113, 53);
    let sim = common::custom(42, false, |net| {
        net.adapter.dns = vec![public];
        net.dns_servers = vec![public];
    });
    let (s, _) = run(&sim, ScanRequest::default());
    assert!(s.notes.contains(&Note::PtrSkippedPublicDns));
    assert!(
        !sim.cmd_log()
            .iter()
            .any(|c| matches!(c.cmd, Cmd::Ptr { .. }))
    );

    let sim = common::custom(42, false, |net| {
        net.adapter.dns = vec![public];
        net.dns_servers = vec![public];
    });
    let req = ScanRequest {
        opts: ScanOptions {
            allow_public_dns: true,
            ..ScanOptions::default()
        },
        ..ScanRequest::default()
    };
    let (s, _) = run(&sim, req);
    assert!(!s.notes.contains(&Note::PtrSkippedPublicDns));
    assert!(s.hosts.iter().any(|h| h.names.dns.is_some()));
}

#[test]
fn hard_deadline_cancels_outstanding_work() {
    // 30 s TCP timeouts cannot finish: the batch is abandoned at 10 s.
    let sim = common::demo(42);
    let req = ScanRequest {
        opts: ScanOptions {
            tcp_timeout_ms: Some(30_000),
            ..ScanOptions::default()
        },
        ..ScanRequest::default()
    };
    let (s, _) = run(&sim, req);
    assert_eq!(s.elapsed_ms, 10_000);
    assert!(!s.cancelled);
    let log = sim.cmd_log();
    assert!(matches!(log.last().unwrap().cmd, Cmd::CancelAll));
}

#[test]
fn neighbor_table_failure_falls_back_to_icmp() {
    let net = SimNetwork::demo(42, false);
    let sim = Arc::new(SimBackend::new(
        net,
        SimOptions {
            neighbors_fail: true,
            ..SimOptions::default()
        },
    ));
    let (s, _) = run(&sim, ScanRequest::default());
    assert!(s.notes.contains(&Note::NeighborTableUnavailable));
    // ICMP, TCP and UDP still find most hosts.
    assert!(s.alive > 25, "{}", s.alive);
    assert_eq!(
        sim.cmd_log()
            .iter()
            .filter(|c| matches!(c.cmd, Cmd::Neighbors { .. }))
            .count(),
        1
    );
}

#[test]
fn scans_are_deterministic() {
    let a = common::demo(7);
    let b = common::demo(7);
    let (sa, ea) = run(&a, ScanRequest::default());
    let (sb, eb) = run(&b, ScanRequest::default());
    assert_eq!(sa.hosts, sb.hosts);
    assert_eq!(ea.len(), eb.len());
    for (x, y) in ea.iter().zip(&eb) {
        assert_eq!(x.at_us, y.at_us);
        assert_eq!(x.event, y.event);
    }
    let la: Vec<_> = a.cmd_log().into_iter().map(|c| (c.at_us, c.cmd)).collect();
    let lb: Vec<_> = b.cmd_log().into_iter().map(|c| (c.at_us, c.cmd)).collect();
    // Tokens differ (job serials); compare everything else.
    let strip = |c: &Cmd| match c {
        Cmd::Ping { ip, timeout_ms, .. } => format!("ping {ip} {timeout_ms}"),
        Cmd::Tcp { ip, port, .. } => format!("tcp {ip}:{port}"),
        Cmd::Ptr { ip, .. } => format!("ptr {ip}"),
        Cmd::Http { ip, port, path, .. } => format!("http {ip}:{port}{path}"),
        Cmd::Udp { kind, to, payload } if *kind != UdpKind::Nbns => {
            format!("udp {kind:?} {to} {payload:?}")
        }
        Cmd::Udp { kind, to, .. } => format!("udp {kind:?} {to}"),
        other => format!("{other:?}"),
    };
    assert_eq!(la.len(), lb.len());
    for ((ta, ca), (tb, cb)) in la.iter().zip(&lb) {
        assert_eq!(ta, tb);
        assert_eq!(strip(ca), strip(cb));
    }
}

#[test]
fn a_one_address_scan_does_not_spin() {
    // Regression: a sweep whose progress does not move for 100 ms must not
    // make the loop wake in 1 µs steps.
    let sim = common::demo(42);
    let gw = sim.network().adapter.gateways[0];
    let t = std::time::Instant::now();
    let (s, _) = run(
        &sim,
        ScanRequest {
            target: lanring_engine::Target::Range(lanring_core::addr::RangeSpec::single(gw)),
            ..ScanRequest::default()
        },
    );
    assert_eq!(s.alive, 1);
    assert!(
        t.elapsed() < std::time::Duration::from_secs(1),
        "{:?}",
        t.elapsed()
    );
}
