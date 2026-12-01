//! Large and routed ranges (SPEC.md §2.5): sequential /24 batches with the
//! corrected pacing rule, routed mode, up to four routed batches at once.

mod common;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

use lanring_core::Mac;
use lanring_core::synth::{HostProfile, NeighborEntry};
use lanring_engine::backend::{Cmd, UdpKind};
use lanring_engine::sim::{LoggedCmd, SimBackend, SimHost, SimNetwork, SimOptions};
use lanring_engine::{LinkScope, ScanOptions, ScanRequest, Target};

use common::run;

/// The time (ms) of the first echo into each /24 block.
fn batch_starts(log: &[LoggedCmd]) -> BTreeMap<[u8; 3], u64> {
    let mut out = BTreeMap::new();
    for c in log {
        if let Cmd::Ping { ip, .. } = c.cmd {
            let o = ip.octets();
            out.entry([o[0], o[1], o[2]]).or_insert(c.at_us / 1000);
        }
    }
    out
}

/// A plain device that answers ARP and ICMP and nothing else.
fn plain(base: &HostProfile, ip: Ipv4Addr) -> SimHost {
    let mut p = base.clone();
    let n = u32::from(ip).to_be_bytes();
    p.ip = ip;
    p.mac = Mac([0x02, 0xD0, n[0], n[1], n[2], n[3]]);
    p.vendor = None;
    p.is_self = false;
    p.is_gateway = false;
    p.neighbor = NeighborEntry::Reachable;
    p.icmp = true;
    p.nbstat = None;
    p.mdns_name = None;
    p.mdns_services.clear();
    p.ptr_name = None;
    p.ssdp = None;
    p.open_ports.clear();
    p.rst_closed = true;
    p.http.clear();
    p.arp_delay_ms = 1.0;
    p.rtt_ms = 2.0;
    SimHost::new(p)
}

#[test]
fn sparse_22_waits_for_the_pacing_cap() {
    // The wide demo: ~120 devices on a /22, so each batch leaves about
    // 220 new Unreachable rows: the next batch waits the full 3 s.
    let sim = Arc::new(SimBackend::demo(42, true));
    let (s, _) = run(&sim, ScanRequest::default());
    assert_eq!(s.range.to_string(), "192.168.76.0/22");
    let starts: Vec<u64> = batch_starts(&sim.cmd_log()).into_values().collect();
    assert_eq!(starts, vec![0, 5000, 10_000, 15_000]);
    assert!(s.alive > 100, "{}", s.alive);
    // The interior .255 of the /22 is an ordinary host.
    assert!(
        s.hosts
            .iter()
            .any(|h| h.ip == Ipv4Addr::new(192, 168, 77, 255))
    );
}

fn dense_22(old_unreachable_in_third: usize) -> SimNetwork {
    let mut net = SimNetwork::demo(42, true);
    let base = net.hosts.values().next().unwrap().profile.clone();
    let subnet = net.subnet().unwrap();
    let mut old = Vec::new();
    for ip in subnet.hosts() {
        if net.hosts.contains_key(&ip) {
            continue;
        }
        let o = ip.octets();
        // Leave 20 dead addresses per /24 (fewer than the 64 of the rule).
        if o[3] % 13 == 0 {
            continue;
        }
        if o[2] == 78 && old.len() < old_unreachable_in_third {
            old.push(ip);
            continue;
        }
        net.insert(plain(&base, ip));
    }
    net.unreachable = old;
    net
}

#[test]
fn dense_22_starts_the_next_batch_at_once() {
    let opts = SimOptions {
        cache_capacity: 4096,
        ..SimOptions::default()
    };
    let sim = Arc::new(SimBackend::new(dense_22(0), opts.clone()));
    let (s, _) = run(&sim, ScanRequest::default());
    let starts: Vec<u64> = batch_starts(&sim.cmd_log()).into_values().collect();
    assert_eq!(starts, vec![0, 2000, 4000, 6000]);
    assert!(s.alive > 900);

    // 150 Unreachable rows that predate the batch do not count (they
    // persist for minutes on Windows): still no wait.
    let sim = Arc::new(SimBackend::new(dense_22(150), opts));
    let (_, _) = run(&sim, ScanRequest::default());
    let starts: Vec<u64> = batch_starts(&sim.cmd_log()).into_values().collect();
    assert_eq!(starts, vec![0, 2000, 4000, 6000]);
}

#[test]
fn a_full_neighbor_cache_raises_a_note() {
    use lanring_engine::Note;
    let opts = SimOptions {
        cache_capacity: 300,
        ..SimOptions::default()
    };
    let sim = Arc::new(SimBackend::new(dense_22(0), opts));
    let (s, _) = run(&sim, ScanRequest::default());
    assert!(s.notes.contains(&Note::NeighborCacheFull));
}

fn routed_net() -> SimNetwork {
    let mut net = SimNetwork::demo(42, false);
    let base = net.hosts.values().next().unwrap().profile.clone();
    let mut pinger = plain(&base, Ipv4Addr::new(10, 20, 30, 5));
    pinger.profile.ptr_name = Some("files.corp.example.".into());
    pinger.profile.nbstat = Some(lanring_core::synth::NbstatAnswer {
        name: "FILES".into(),
        group: Some("CORP".into()),
        unit_id: Mac::ZERO,
    });
    net.insert(pinger);
    // ICMP dropped, SSH open: found by the TCP discovery.
    let mut ssh = plain(&base, Ipv4Addr::new(10, 20, 30, 77));
    ssh.profile.icmp = false;
    ssh.profile.rst_closed = false;
    ssh.profile.open_ports = vec![22];
    ssh.profile.mdns_name = Some("ssh.local".into());
    ssh.profile.ssdp = None;
    net.insert(ssh);
    net
}

#[test]
fn routed_range_uses_icmp_tcp_ptr_and_nbstat_only() {
    let sim = Arc::new(SimBackend::new(routed_net(), SimOptions::default()));
    let range = "10.20.30.0/24".parse().unwrap();
    let (s, _) = run(
        &sim,
        ScanRequest {
            target: Target::Range(range),
            ..ScanRequest::default()
        },
    );
    assert_eq!(s.link, LinkScope::Routed);
    let ips: Vec<Ipv4Addr> = s.hosts.iter().map(|h| h.ip).collect();
    assert_eq!(
        ips,
        vec![Ipv4Addr::new(10, 20, 30, 5), Ipv4Addr::new(10, 20, 30, 77)]
    );
    let ssh = &s.hosts[1];
    assert_eq!(ssh.alive_by.names(), vec!["tcp"]);
    assert!(ssh.names.mdns.is_none(), "no mDNS when routed");
    let files = &s.hosts[0];
    assert_eq!(files.names.nbns.as_deref(), Some("FILES"));
    assert_eq!(files.names.dns.as_deref(), Some("files.corp.example."));
    let log = sim.cmd_log();
    // One neighbor snapshot (identity), no multicast, no mDNS / SSDP, no
    // HTTP.
    assert_eq!(
        log.iter()
            .filter(|c| matches!(c.cmd, Cmd::Neighbors { .. }))
            .count(),
        1
    );
    for c in &log {
        match &c.cmd {
            Cmd::Udp { kind, .. } => assert_eq!(*kind, UdpKind::Nbns),
            Cmd::Http { .. } => panic!("HTTP when routed"),
            _ => {}
        }
    }
    // TCP discovery on 80, 443, 22, 445, 3389 to every address.
    let discovery = log
        .iter()
        .filter(
            |c| matches!(c.cmd, Cmd::Tcp { port, .. } if [80, 443, 22, 445, 3389].contains(&port)),
        )
        .count();
    assert!(discovery >= 254 * 5);
    // Routed TCP deadline 800 ms.
    assert!(log.iter().all(|c| match c.cmd {
        Cmd::Tcp { timeout_ms, .. } => timeout_ms == 800,
        _ => true,
    }));
    // The identity of a routed scan is the range itself, never the local
    // network.
    let id = s.identity.unwrap();
    assert_eq!(id.subnet.to_string(), "10.20.30.0/24");
    assert!(id.gateway_mac.is_none());
}

#[test]
fn routed_batches_run_four_at_once() {
    let sim = Arc::new(SimBackend::new(routed_net(), SimOptions::default()));
    let (s, _) = run(
        &sim,
        ScanRequest {
            target: Target::Range("10.20.24.0/21".parse().unwrap()),
            opts: ScanOptions {
                ports: Vec::new(),
                ..ScanOptions::default()
            },
            ..ScanRequest::default()
        },
    );
    // Four start at once; the next four when those have swept (2.0 s).
    // Their first echoes leave as the ≤ 1024 echo slots free up (the kick
    // 2 echoes of the first four are still in flight until 2.2 s).
    let starts: Vec<u64> = batch_starts(&sim.cmd_log()).into_values().collect();
    assert_eq!(starts.len(), 8);
    assert!(starts[..4].iter().all(|&t| t == 0), "{starts:?}");
    assert!(
        starts[4..].iter().all(|&t| (2000..=2200).contains(&t)),
        "{starts:?}"
    );
    assert_eq!(s.alive, 1);
}

#[test]
fn excludes_hold_in_every_mode() {
    // The same rule as `safety::excluded_hosts_receive_nothing_unicast`,
    // over the other code paths: routed batches (TCP discovery, NBSTAT,
    // PTR), the on-link /22 with pacing, a re-probe of the excluded
    // address itself, gentle mode and a cancelled scan.
    let check = |sim: &SimBackend, excluded: &[Ipv4Addr]| {
        let log = sim.cmd_log();
        assert!(!log.is_empty());
        for c in &log {
            for ip in c.cmd.recipients() {
                assert!(!excluded.contains(&ip), "{ip} received {:?}", c.cmd);
            }
            if let Some(t) = c.cmd.target() {
                assert!(!excluded.contains(&t), "{:?}", c.cmd);
            }
        }
    };
    let req = |target: Target, exclude: &[Ipv4Addr], opts: ScanOptions| {
        let mut opts = opts;
        for &ip in exclude {
            opts.exclude.add_ip(ip);
        }
        ScanRequest {
            target,
            opts,
            ..ScanRequest::default()
        }
    };

    // Routed: one present, one ICMP-dropping host excluded.
    let excl = [Ipv4Addr::new(10, 20, 30, 5), Ipv4Addr::new(10, 20, 30, 77)];
    let sim = Arc::new(SimBackend::new(routed_net(), SimOptions::default()));
    let (s, _) = run(
        &sim,
        req(
            Target::Range("10.20.30.0/24".parse().unwrap()),
            &excl,
            ScanOptions::default(),
        ),
    );
    check(&sim, &excl);
    assert!(s.hosts.is_empty());

    // The wide demo /22 (four on-link batches, pacing), with a .251 (an
    // address the demo keeps free) in every block.
    let excl: Vec<Ipv4Addr> = (76..=79).map(|c| Ipv4Addr::new(192, 168, c, 251)).collect();
    let sim = Arc::new(SimBackend::demo(42, true));
    let (s, _) = run(&sim, req(Target::Auto, &excl, ScanOptions::default()));
    check(&sim, &excl);
    assert!(s.alive > 100);
    assert_eq!(s.per_source.guard_blocked, 0);

    // A re-probe of an excluded address sends nothing at all to it.
    let gw = SimNetwork::demo(42, false).adapter.gateways[0];
    let sim = Arc::new(SimBackend::demo(42, false));
    let (_, _) = run(
        &sim,
        req(
            Target::Range(lanring_core::addr::RangeSpec::single(gw)),
            &[gw],
            ScanOptions {
                discovery: false,
                ..ScanOptions::default()
            },
        ),
    );
    check(&sim, &[gw]);

    // Gentle mode.
    let excluded = [Ipv4Addr::new(192, 168, 77, 251)];
    let sim = Arc::new(SimBackend::demo(7, false));
    let (_, _) = run(
        &sim,
        req(
            Target::Auto,
            &excluded,
            ScanOptions {
                gentle: true,
                ..ScanOptions::default()
            },
        ),
    );
    check(&sim, &excluded);

    // Cancelled mid-sweep (CancelAll goes out; still nothing to it).
    let sim = Arc::new(SimBackend::demo_realtime(7, false, 4.0));
    let job = lanring_engine::ScanJob::start(
        sim.clone(),
        req(Target::Auto, &excluded, ScanOptions::default()),
        Arc::new(|| {}),
    )
    .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(150));
    job.cancel();
    let s = job.wait();
    assert!(s.cancelled);
    check(&sim, &excluded);
    assert!(
        sim.cmd_log()
            .iter()
            .any(|c| matches!(c.cmd, Cmd::CancelAll))
    );
}
