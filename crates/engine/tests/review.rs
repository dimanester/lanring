//! Regressions found in the M2 adversarial review (simulator).

mod common;

use std::net::Ipv4Addr;
use std::sync::Arc;

use lanring_core::host::DeviceKind;
use lanring_core::synth::{demo_known_store, demo_network};
use lanring_engine::backend::Cmd;
use lanring_engine::sim::{SimBackend, SimNetwork, SimOptions};
use lanring_engine::{ScanJob, ScanOptions, ScanRequest, Target};

use common::{cmds_to, run};

/// A sweep as long as the CLI allows (`--sweep 10000`) still publishes
/// the alive set and leaves time for the follow-ups: the confirm window
/// and the batch deadline move with the sweep.
#[test]
fn a_long_sweep_still_publishes_the_alive_set() {
    let mut net = SimNetwork::demo(42, false);
    // A gone device with a cached Stale entry: Unreachable at 8 s (Delay
    // 5 s, probes 3 s), so a 10 s sweep never lists it.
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
    req.opts.sweep_ms = 10_000;
    let (s, _) = run(&sim, req);
    assert!(!s.cancelled);
    assert_eq!(s.per_source.alive_set_ms, Some(10_000));
    assert!(s.hosts.iter().all(|h| h.ip != stale_ip));
    // Follow-ups after the sweep still ran (names and ports).
    let with_ports = s.hosts.iter().filter(|h| !h.ports.is_empty()).count();
    assert!(with_ports > 20, "{with_ports} of {}", s.hosts.len());
    assert!(s.hosts.iter().any(|h| h.names.nbns.is_some() && !h.is_self));
    assert!(
        (10_000..=18_000).contains(&s.elapsed_ms),
        "{}",
        s.elapsed_ms
    );
}

/// "Re-probe host" skips discovery, but a MAC exclude must still hold
/// when the neighbor table did not list the host before the scan: the
/// follow-ups wait until the MAC is known.
#[test]
fn reprobe_honors_a_mac_exclude_learned_during_the_scan() {
    let mut net = SimNetwork::demo(42, false);
    let nas = net
        .present()
        .find(|h| h.profile.vendor == Some("Synology"))
        .unwrap()
        .profile
        .clone();
    net.host_mut(nas.ip).unwrap().cached = None;
    let sim = Arc::new(SimBackend::new(net, SimOptions::default()));
    let mut opts = ScanOptions {
        discovery: false,
        ..ScanOptions::default()
    };
    opts.exclude.add_mac(nas.mac);
    let req = ScanRequest {
        target: Target::Range(lanring_core::addr::RangeSpec::single(nas.ip)),
        opts,
        ..ScanRequest::default()
    };
    let (_, _) = run(&sim, req);
    let log = sim.cmd_log();
    let to = cmds_to(&log, nas.ip);
    // The first echo cannot be avoided (documented); nothing else.
    assert!(
        to.iter().all(|c| matches!(c.cmd, Cmd::Ping { .. })),
        "{to:?}"
    );
    assert!(to.len() <= 1, "{to:?}");
}

/// The same for the known store's "Don't probe" flag (keyed by MAC):
/// ICMP only, also when re-probing a device the neighbor table forgot.
#[test]
fn reprobe_honors_a_no_probe_device_by_mac() {
    let demo = demo_network(42, false);
    let store = demo_known_store(&demo);
    let cam = demo
        .hosts
        .iter()
        .filter(|h| h.kind == DeviceKind::Camera)
        .find(|h| store.networks[0].find_host(h).is_some_and(|d| d.no_probe))
        .map(|h| h.ip)
        .unwrap();
    let mut net = SimNetwork::demo(42, false);
    net.host_mut(cam).unwrap().cached = None;
    let sim = Arc::new(SimBackend::new(net, SimOptions::default()));
    let req = ScanRequest {
        target: Target::Range(lanring_core::addr::RangeSpec::single(cam)),
        opts: ScanOptions {
            discovery: false,
            ..ScanOptions::default()
        },
        known: Some(Arc::new(store)),
        ..ScanRequest::default()
    };
    let (s, _) = run(&sim, req);
    let log = sim.cmd_log();
    let to = cmds_to(&log, cam);
    assert!(!to.is_empty());
    assert!(
        to.iter().all(|c| matches!(c.cmd, Cmd::Ping { .. })),
        "{to:?}"
    );
    assert_eq!(s.per_source.guard_blocked, 0);
}

/// Two jobs on one backend never run at the same time: the second waits
/// for the first, so neither steals the other's replies nor has its
/// work cancelled by the other's final `CancelAll`.
#[test]
fn jobs_on_one_backend_are_serialized() {
    let reference = {
        let sim = Arc::new(SimBackend::demo(42, false));
        run(&sim, ScanRequest::default()).0
    };
    let sim = Arc::new(SimBackend::demo_realtime(42, false, 8.0));
    let mut a = ScanJob::start(sim.clone(), ScanRequest::default(), Arc::new(|| {})).unwrap();
    let mut b = ScanJob::start(sim.clone(), ScanRequest::default(), Arc::new(|| {})).unwrap();
    let sb = b.join();
    assert!(a.is_finished());
    let sa = a.join();
    // Alive hosts with their open ports and NBSTAT names: echoes, TCP
    // and NBSTAT replies carry the job's token or come once, so a stolen
    // reply shows up here.
    type Row = (Ipv4Addr, Vec<u16>, Option<String>, bool);
    let ips = |s: &lanring_engine::ScanSummary| -> Vec<Row> {
        s.hosts
            .iter()
            .filter(|h| h.is_alive())
            .map(|h| {
                (
                    h.ip,
                    h.open_ports().collect(),
                    h.names.nbns.clone(),
                    h.rtt_ms.is_some(),
                )
            })
            .collect()
    };
    assert_eq!(ips(&sa), ips(&reference));
    assert_eq!(ips(&sb), ips(&reference));

    // A cancelled job followed at once by a new one: the new one is
    // complete.
    let mut a = ScanJob::start(sim.clone(), ScanRequest::default(), Arc::new(|| {})).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(60));
    a.cancel();
    let mut b = ScanJob::start(sim.clone(), ScanRequest::default(), Arc::new(|| {})).unwrap();
    assert!(a.join().cancelled);
    let sb = b.join();
    assert!(!sb.cancelled);
    assert_eq!(ips(&sb), ips(&reference));
}

/// The on-link network's own network and broadcast addresses are never
/// probed, even when the typed range lists them (`a.b.c.0-255`, a single
/// `a.b.c.255`, or a larger CIDR around the on-link /24): an echo or a
/// datagram to the broadcast address would reach every host on the link,
/// excluded ones included.
#[test]
fn onlink_network_and_broadcast_addresses_get_nothing() {
    let net_addr = Ipv4Addr::new(192, 168, 77, 0);
    let bcast = Ipv4Addr::new(192, 168, 77, 255);
    for target in [
        "192.168.77.0-192.168.77.255",
        "192.168.77.255",
        "192.168.76.0/22",
    ] {
        let sim = common::demo(42);
        let mut req = ScanRequest {
            target: Target::Range(target.parse().unwrap()),
            ..ScanRequest::default()
        };
        req.opts.max_hosts = 4096;
        let (s, _) = run(&sim, req);
        assert!(!s.cancelled);
        let log = sim.cmd_log();
        for ip in [net_addr, bcast] {
            let to = cmds_to(&log, ip);
            assert!(to.is_empty(), "{target}: {to:?}");
        }
        assert_eq!(s.per_source.guard_blocked, 0, "{target}");
    }
}
