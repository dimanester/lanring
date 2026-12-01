//! Events, cancellation, end-to-end results and the known store on the
//! simulator.

mod common;

use std::collections::{BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use lanring_core::Mac;
use lanring_core::host::{HostState, NameSource};
use lanring_core::known::{DeviceKey, KnownStore};
use lanring_core::synth::{demo_known_store, demo_network};
use lanring_engine::backend::{Cmd, Medium};
use lanring_engine::sim::{SimBackend, SimNetwork, SimOptions};
use lanring_engine::store::record_summary;
use lanring_engine::{Note, ScanEvent, ScanJob, ScanOptions, ScanRequest, Target, TimedEvent};

use common::run;

fn check_coalescing(events: &[TimedEvent]) {
    let mut last_host: HashMap<Ipv4Addr, u64> = HashMap::new();
    let mut found: BTreeSet<Ipv4Addr> = BTreeSet::new();
    let mut last_progress: Option<u64> = None;
    for e in events {
        match &e.event {
            ScanEvent::HostFound(h) => {
                assert!(found.insert(h.ip), "{} found twice", h.ip);
                last_host.insert(h.ip, e.at_us);
            }
            ScanEvent::HostUpdated(h) => {
                assert!(found.contains(&h.ip), "{} updated before found", h.ip);
                let prev = last_host.insert(h.ip, e.at_us).unwrap();
                assert!(
                    e.at_us - prev >= 50_000,
                    "{}: updates {} µs apart",
                    h.ip,
                    e.at_us - prev
                );
            }
            ScanEvent::Progress(_) => {
                if let Some(p) = last_progress {
                    assert!(e.at_us - p >= 100_000, "progress {} µs apart", e.at_us - p);
                }
                last_progress = Some(e.at_us);
            }
            _ => {}
        }
    }
}

#[test]
fn events_are_coalesced() {
    for (seed, wide) in [(42, false), (7, false), (42, true)] {
        let sim = Arc::new(SimBackend::demo(seed, wide));
        let (s, events) = run(&sim, ScanRequest::default());
        check_coalescing(&events);
        // Every host of the summary was announced.
        let found: BTreeSet<Ipv4Addr> = events
            .iter()
            .filter_map(|e| match &e.event {
                ScanEvent::HostFound(h) => Some(h.ip),
                _ => None,
            })
            .collect();
        assert!(s.hosts.iter().all(|h| found.contains(&h.ip)));
        // Progress is not starved: about 10 Hz during the sweep.
        let progress = events
            .iter()
            .filter(|e| matches!(e.event, ScanEvent::Progress(_)) && e.at_us <= 2_000_000)
            .count();
        assert!(progress >= 15, "{progress}");
    }
}

#[test]
fn results_match_the_synthetic_expectation() {
    // core::synth builds the host a full scan should produce from each
    // profile, through the real merge rules and classify. The engine,
    // asking the simulator, must arrive at the same names (and thus the
    // same display name by priority), services, ports, titles, UPnP and
    // kind.
    for seed in [42, 7, 1234] {
        let demo = demo_network(seed, false);
        let sim = common::demo(seed);
        let (s, _) = run(&sim, ScanRequest::default());
        let suffix = Some(demo.adapter.dns_suffix.as_str());
        let by_ip: HashMap<Ipv4Addr, &lanring_core::host::Host> =
            s.hosts.iter().map(|h| (h.ip, h)).collect();
        let mut checked = 0;
        for (p, want) in demo.profiles.iter().zip(&demo.hosts) {
            if !p.present() {
                continue;
            }
            let got = by_ip
                .get(&p.ip)
                .unwrap_or_else(|| panic!("{} missing", p.ip));
            assert!(got.is_alive(), "{}", p.ip);
            assert_eq!(
                got.best_name(None, suffix),
                want.best_name(None, suffix),
                "{} name",
                p.ip
            );
            if !p.is_self {
                assert_eq!(got.names, want.names, "{} names", p.ip);
                assert_eq!(got.mac, want.mac, "{} mac", p.ip);
            }
            assert_eq!(got.mdns_services, want.mdns_services, "{} services", p.ip);
            assert_eq!(
                got.open_ports().collect::<Vec<_>>(),
                want.open_ports().collect::<Vec<_>>(),
                "{} ports",
                p.ip
            );
            // The synthetic host lists the titled pages; the engine also
            // records heads without a title (AirPlay's 404 on 5000).
            let titled: Vec<_> = got.http.iter().filter(|h| h.title.is_some()).collect();
            assert_eq!(
                titled,
                want.http.iter().collect::<Vec<_>>(),
                "{} http",
                p.ip
            );
            assert_eq!(got.upnp, want.upnp, "{} upnp", p.ip);
            assert_eq!(got.kind, want.kind, "{} kind", p.ip);
            assert_eq!(got.shared_mac, want.shared_mac, "{} shared", p.ip);
            checked += 1;
        }
        assert!(checked >= 35);
        // Display-name priority: NBSTAT beats mDNS, DNS and SSDP.
        let nas = s
            .hosts
            .iter()
            .find(|h| h.names.nbns.as_deref() == Some("DISKSTATION"))
            .unwrap();
        assert!(nas.names.dns.is_some() && nas.names.ssdp.is_some());
        assert_eq!(
            nas.best_name(None, suffix),
            Some(("DISKSTATION".to_string(), NameSource::Nbns))
        );
        // A custom name from the store beats them all.
        assert_eq!(
            nas.best_name(Some("Family NAS"), suffix).unwrap().1,
            NameSource::Custom
        );
    }
}

#[test]
fn cancel_ends_the_scan_at_once() {
    // Real-time pacing: the scan runs on the wall clock, so it can be
    // stopped in the middle.
    let sim = Arc::new(SimBackend::demo_realtime(42, false, 1.0));
    let notified = Arc::new(AtomicUsize::new(0));
    let n = Arc::clone(&notified);
    let mut job = ScanJob::start(
        sim.clone(),
        ScanRequest::default(),
        Arc::new(move || {
            n.fetch_add(1, Ordering::Relaxed);
        }),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(400));
    let t = Instant::now();
    job.cancel();
    let s = job.join();
    assert!(
        t.elapsed() < Duration::from_millis(250),
        "{:?}",
        t.elapsed()
    );
    assert!(s.cancelled);
    assert!(s.elapsed_ms < 1500, "{}", s.elapsed_ms);
    // Partial results: the hosts found by then.
    assert!(!s.hosts.is_empty());
    let events: Vec<ScanEvent> = job.try_iter().collect();
    match events.last() {
        Some(ScanEvent::Done(d)) => assert!(d.cancelled),
        other => panic!("{other:?}"),
    }
    assert!(notified.load(Ordering::Relaxed) >= events.len());
    assert!(
        sim.cmd_log()
            .iter()
            .any(|c| matches!(c.cmd, Cmd::CancelAll))
    );
    // A cancelled scan records nothing.
    let mut store = KnownStore::new();
    assert!(record_summary(&mut store, &s, 0).is_none());
}

#[test]
fn dropping_a_job_cancels_it() {
    let sim = Arc::new(SimBackend::demo_realtime(42, false, 1.0));
    let job = ScanJob::start(sim.clone(), ScanRequest::default(), Arc::new(|| {})).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    drop(job);
    let t = Instant::now();
    while !sim
        .cmd_log()
        .iter()
        .any(|c| matches!(c.cmd, Cmd::CancelAll))
    {
        assert!(t.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn demo_animates_in_real_time() {
    // Speed 2: the 7 s demo scan takes about 3.5 s of wall time.
    let sim = Arc::new(SimBackend::demo_realtime(42, false, 2.0));
    let t = Instant::now();
    let (s, _) = run(&sim, ScanRequest::default());
    let wall = t.elapsed();
    assert!(!s.cancelled);
    assert!(s.elapsed_ms >= 6900, "{}", s.elapsed_ms);
    assert!(
        wall >= Duration::from_millis(3300) && wall < Duration::from_secs(6),
        "{wall:?}"
    );
}

#[test]
fn known_store_new_devices_and_offline_on_rescan() {
    // Scan 1: the baseline.
    let net1 = SimNetwork::demo(42, false);
    let sim = Arc::new(SimBackend::new(net1.clone(), SimOptions::default()));
    let (s1, _) = run(&sim, ScanRequest::default());
    let mut store = KnownStore::new();
    let o1 = record_summary(&mut store, &s1, 1_000).unwrap();
    assert!(o1.baseline);
    assert!(o1.new_devices.is_empty());
    let id = o1.network_id.clone();
    assert!(id.starts_with("gw="), "{id}");

    // Scan 2: a plug left, a new phone joined.
    let mut net2 = net1.clone();
    let gone = net2
        .hosts
        .values()
        .find(|h| h.profile.vendor == Some("Espressif") && h.profile.present())
        .unwrap()
        .profile
        .clone();
    net2.remove(gone.ip);
    let mut phone = net2
        .hosts
        .values()
        .find(|h| h.profile.mdns_name.as_deref() == Some("iPad.local"))
        .unwrap()
        .clone();
    let new_ip = (30..250)
        .map(|o| Ipv4Addr::new(192, 168, 77, o))
        .find(|ip| !net2.hosts.contains_key(ip) && *ip != gone.ip)
        .unwrap();
    let new_mac = Mac([0x02, 0x99, 0x88, 0x77, 0x66, 0x55]);
    phone.profile.ip = new_ip;
    phone.profile.mac = new_mac;
    phone.profile.mdns_name = Some("Guest-iPad.local".into());
    phone.cached = None;
    net2.insert(phone);
    let sim = Arc::new(SimBackend::new(net2, SimOptions::default()));
    let (s2, _) = run(
        &sim,
        ScanRequest {
            known: Some(Arc::new(store.clone())),
            ..ScanRequest::default()
        },
    );
    assert_eq!(s2.known_network.as_deref(), Some(id.as_str()));
    let off: Vec<Ipv4Addr> = s2.offline.iter().map(|h| h.ip).collect();
    assert_eq!(off, vec![gone.ip]);
    assert_eq!(s2.offline[0].state, HostState::OfflineKnown);
    assert_eq!(s2.offline[0].mac, Some(gone.mac));
    let net = store.network(&id).unwrap();
    let new_host = s2.hosts.iter().find(|h| h.ip == new_ip).unwrap();
    assert!(net.is_new(new_host));
    let o2 = record_summary(&mut store, &s2, 2_000).unwrap();
    assert!(!o2.baseline);
    assert_eq!(o2.new_devices, vec![DeviceKey::Mac(new_mac)]);
}

#[test]
fn demo_known_store_gives_offline_devices() {
    let demo = demo_network(42, false);
    let store = demo_known_store(&demo);
    let sim = common::demo(42);
    let (s, _) = run(
        &sim,
        ScanRequest {
            known: Some(Arc::new(store)),
            ..ScanRequest::default()
        },
    );
    assert_eq!(s.offline.len(), 2);
    assert!(s.offline.iter().all(|h| h.state == HostState::OfflineKnown));
}

#[test]
fn wifi_isolation_and_silent_multicast_notes() {
    let sim = common::custom(42, false, |net| {
        net.adapter.medium = Medium::Wifi;
        net.hosts
            .retain(|_, h| h.profile.is_self || h.profile.is_gateway);
        for h in net.hosts.values_mut() {
            h.profile.ssdp = None;
        }
    });
    let (s, _) = run(&sim, ScanRequest::default());
    assert_eq!(s.alive, 2);
    assert!(s.notes.contains(&Note::WifiIsolationSuspected));
    assert!(s.notes.contains(&Note::NoMulticastReplies));
    // The same on Ethernet is just a small network.
    let sim = common::custom(42, false, |net| {
        net.hosts
            .retain(|_, h| h.profile.is_self || h.profile.is_gateway);
    });
    let (s, _) = run(&sim, ScanRequest::default());
    assert!(!s.notes.contains(&Note::WifiIsolationSuspected));
}

#[test]
fn reprobe_one_host_skips_discovery() {
    let sim = common::demo(42);
    let net = sim.network();
    let nas = net
        .present()
        .find(|h| h.profile.vendor == Some("Synology"))
        .unwrap()
        .profile
        .ip;
    let req = ScanRequest {
        target: Target::Range(lanring_core::addr::RangeSpec::single(nas)),
        opts: ScanOptions {
            discovery: false,
            ..ScanOptions::default()
        },
        ..ScanRequest::default()
    };
    let (s, _) = run(&sim, req);
    assert_eq!(s.hosts.len(), 1);
    let h = &s.hosts[0];
    assert_eq!(h.ip, nas);
    assert!(h.names.nbns.is_some() && !h.ports.is_empty());
    let log = sim.cmd_log();
    // No multicast, probes at t = 0 (after the snapshot), no second kick.
    assert!(
        !log.iter()
            .any(|c| matches!(&c.cmd, Cmd::Udp { to, .. } if to.ip().is_multicast()))
    );
    assert!(
        log.iter()
            .any(|c| matches!(c.cmd, Cmd::Tcp { .. }) && c.at_us == 0)
    );
    assert_eq!(
        log.iter()
            .filter(|c| matches!(c.cmd, Cmd::Ping { .. }))
            .count(),
        1
    );
    assert!(s.elapsed_ms < 2500, "{}", s.elapsed_ms);
}

#[test]
fn gentle_mode_paces_echoes() {
    let sim = common::demo(42);
    let req = ScanRequest {
        opts: ScanOptions {
            gentle: true,
            ..ScanOptions::default()
        },
        ..ScanRequest::default()
    };
    let (s, _) = run(&sim, req);
    let times: Vec<u64> = sim
        .cmd_log()
        .iter()
        .filter(|c| matches!(c.cmd, Cmd::Ping { .. }) && c.at_us < 1_200_000)
        .map(|c| c.at_us)
        .collect();
    assert_eq!(times.len(), 253);
    assert!(times.windows(2).all(|w| w[1] - w[0] >= 4000));
    // Kick 2 still reaches every silent host, including those whose
    // (late) kick-1 echo was still out at 1.2 s.
    let kick2 = sim
        .cmd_log()
        .iter()
        .filter(|c| matches!(c.cmd, Cmd::Ping { .. }) && c.at_us >= 1_200_000)
        .count();
    assert!(kick2 > 200, "{kick2}");
    assert!(s.alive > 30);
}
