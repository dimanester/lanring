//! Safety rules on the simulator: excludes, "Don't probe", reply caps,
//! size caps and refused scopes (SPEC.md §2.5, §3).

mod common;

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::sync::Arc;

use lanring_core::addr::{RangeSpec, Scope};
use lanring_core::host::DeviceKind;
use lanring_core::synth::{demo_known_store, demo_network};
use lanring_engine::backend::{Adapter, Cmd, NeighborState};
use lanring_engine::scan::plan;
use lanring_engine::sim::{SimBackend, SimNetwork, SimOptions, unicast_recipients};
use lanring_engine::{ExcludeList, LinkScope, Note, ScanOptions, ScanRequest, StartError, Target};

use common::{cmds_to, run};

fn req_with(opts: ScanOptions) -> ScanRequest {
    ScanRequest {
        opts,
        ..ScanRequest::default()
    }
}

#[test]
fn excluded_hosts_receive_nothing_unicast() {
    let mut net = SimNetwork::demo(42, false);
    // A present printer with a cached Reachable entry (it shows up
    // passively), an address the demo keeps free, a whole range, a DNS server
    // that is also the gateway, and a device excluded by MAC.
    let printer = net
        .hosts
        .values()
        .find(|h| h.profile.mdns_services.iter().any(|s| s == "_ipp._tcp"))
        .unwrap()
        .profile
        .ip;
    net.host_mut(printer).unwrap().cached = Some(NeighborState::Reachable);
    let by_mac = net
        .hosts
        .values()
        .find(|h| {
            h.profile.present()
                && !h.profile.is_gateway
                && !h.profile.is_self
                && h.profile.ip != printer
                && h.profile.ssdp.is_some()
        })
        .unwrap()
        .profile
        .clone();
    net.host_mut(by_mac.ip).unwrap().cached = Some(NeighborState::Stale);
    let gw = net.adapter.gateways[0];
    let excluded = Ipv4Addr::new(192, 168, 77, 251);
    let mut exclude: ExcludeList = format!("{printer},{excluded},192.168.77.240/29")
        .parse()
        .unwrap();
    exclude.add_ip(gw);
    exclude.add_mac(by_mac.mac);
    let sim = Arc::new(SimBackend::new(net.clone(), SimOptions::default()));
    let (s, _) = run(
        &sim,
        req_with(ScanOptions {
            exclude: exclude.clone(),
            ..ScanOptions::default()
        }),
    );
    let log = sim.cmd_log();
    let sent = unicast_recipients(&log);
    for ip in [printer, excluded, gw, by_mac.ip] {
        assert!(!sent.contains(&ip), "{ip} received {:?}", cmds_to(&log, ip));
    }
    for o in 240..=247 {
        assert!(!sent.contains(&Ipv4Addr::new(192, 168, 77, o)));
    }
    // Nothing *about* them either (no PTR for them, no PTR to the
    // excluded DNS server).
    for c in &log {
        if let Some(t) = c.cmd.target() {
            assert!(!exclude.contains_ip(t), "{:?}", c.cmd);
        }
    }
    assert!(!log.iter().any(|c| matches!(c.cmd, Cmd::Ptr { .. })));
    assert!(!s.notes.contains(&Note::PtrSkippedPublicDns));
    // The guard never had to step in: the queues filtered them.
    assert_eq!(s.per_source.guard_blocked, 0);
    // The printer still appears passively (neighbor table, multicast), but
    // nothing was probed.
    let p = s.hosts.iter().find(|h| h.ip == printer).unwrap();
    assert!(p.is_alive());
    assert!(p.ports.is_empty() && p.http.is_empty() && p.upnp.is_none());
    // The MAC-excluded device answered SSDP multicast but got no LOCATION
    // fetch.
    let m = s.hosts.iter().find(|h| h.ip == by_mac.ip).unwrap();
    assert!(m.upnp.is_none() && m.ports.is_empty());
    // Every other alive host was still scanned normally.
    assert!(s.hosts.iter().filter(|h| !h.ports.is_empty()).count() > 20);
}

#[test]
fn no_probe_hosts_get_icmp_only() {
    // By option ...
    let sim = common::demo(42);
    let net = sim.network();
    let nas = net
        .present()
        .find(|h| h.profile.vendor == Some("Synology"))
        .unwrap()
        .profile
        .ip;
    let mut no_probe = ExcludeList::new();
    no_probe.add_ip(nas);
    let (s, _) = run(
        &sim,
        req_with(ScanOptions {
            no_probe,
            ..ScanOptions::default()
        }),
    );
    let log = sim.cmd_log();
    let to_nas = cmds_to(&log, nas);
    assert!(!to_nas.is_empty());
    assert!(to_nas.iter().all(|c| matches!(c.cmd, Cmd::Ping { .. })));
    assert!(s.hosts.iter().find(|h| h.ip == nas).unwrap().is_alive());

    // ... and by the known store's "Don't probe" flag (the demo camera, by
    // MAC).
    let demo = demo_network(42, false);
    let store = demo_known_store(&demo);
    let cameras: Vec<Ipv4Addr> = demo
        .hosts
        .iter()
        .filter(|h| h.kind == DeviceKind::Camera)
        .filter(|h| store.networks[0].find_host(h).is_some_and(|d| d.no_probe))
        .map(|h| h.ip)
        .collect();
    assert!(!cameras.is_empty());
    let sim = common::demo(42);
    let (s, _) = run(
        &sim,
        ScanRequest {
            known: Some(Arc::new(store)),
            ..ScanRequest::default()
        },
    );
    let log = sim.cmd_log();
    for ip in cameras {
        let to = cmds_to(&log, ip);
        assert!(!to.is_empty());
        assert!(to.iter().all(|c| matches!(c.cmd, Cmd::Ping { .. })), "{ip}");
        let h = s.hosts.iter().find(|h| h.ip == ip).unwrap();
        assert!(h.is_alive() && h.ports.is_empty() && h.http.is_empty());
    }
    assert_eq!(s.per_source.guard_blocked, 0);
}

#[test]
fn replies_from_outside_the_range_and_floods_are_capped() {
    let mut net = SimNetwork::demo(42, false);
    let tv = net
        .hosts
        .values()
        .find(|h| h.profile.ssdp.is_some() && !h.profile.is_gateway)
        .unwrap()
        .profile
        .ip;
    net.host_mut(tv).unwrap().flood = 50;
    let sim = Arc::new(SimBackend::new(net.clone(), SimOptions::default()));
    let (s, _) = run(&sim, ScanRequest::default());
    // 2 multicast rounds × 53 responses + 1 unicast: 8 parsed.
    assert!(
        s.per_source.udp_ignored >= 2 * 53 - 8,
        "{}",
        s.per_source.udp_ignored
    );
    // One description fetch per (ip, LOCATION).
    let fetches = sim
        .cmd_log()
        .iter()
        .filter(|c| matches!(&c.cmd, Cmd::Http { ip, path, .. } if *ip == tv && path != "/"))
        .count();
    assert_eq!(fetches, 1);
    assert!(s.hosts.iter().find(|h| h.ip == tv).unwrap().upnp.is_some());

    // A sub-range: SSDP / mDNS replies from devices outside it are
    // ignored, and nothing outside it is probed.
    let sim = Arc::new(SimBackend::new(net, SimOptions::default()));
    let range: RangeSpec = "192.168.77.1-60".parse().unwrap();
    let (s, _) = run(
        &sim,
        ScanRequest {
            target: Target::Range(range),
            ..ScanRequest::default()
        },
    );
    assert!(s.hosts.iter().all(|h| range.contains_host(h.ip)));
    let sent = unicast_recipients(&sim.cmd_log());
    let dns = sim.network().dns_servers;
    assert!(
        sent.iter()
            .all(|ip| range.contains_host(*ip) || dns.contains(ip))
    );
    assert!(s.per_source.udp_ignored > 0);
}

fn adapter_with(ip: [u8; 4], prefix: u8) -> SimNetwork {
    let mut net = SimNetwork::demo(42, false);
    net.adapter.ipv4 = vec![(Ipv4Addr::from(ip), prefix)];
    net
}

#[test]
fn refusals_and_caps() {
    let sim = common::demo(42);
    let p = |r: &str, opts: ScanOptions| {
        plan(
            &*sim,
            &ScanRequest {
                target: Target::Range(r.parse().unwrap()),
                opts,
                ..ScanRequest::default()
            },
        )
    };
    let d = ScanOptions::default;
    assert_eq!(
        p("127.0.0.0/24", d()),
        Err(StartError::Refused(Scope::Loopback))
    );
    assert_eq!(
        p("224.0.0.0/24", d()),
        Err(StartError::Refused(Scope::Multicast))
    );
    assert_eq!(
        p("240.0.0.0/24", d()),
        Err(StartError::Refused(Scope::Reserved))
    );
    assert_eq!(
        p("192.0.2.0/24", d()),
        Err(StartError::Refused(Scope::Reserved))
    );
    // Touching loopback anywhere refuses the whole range.
    assert_eq!(
        p(
            "126.255.255.0-127.0.0.5",
            ScanOptions {
                allow_public: true,
                ..d()
            }
        ),
        Err(StartError::Refused(Scope::Loopback))
    );
    assert_eq!(
        p("8.8.8.0/24", d()),
        Err(StartError::NeedsConfirmation(Scope::Public))
    );
    assert_eq!(
        p("100.64.0.0/24", d()),
        Err(StartError::NeedsConfirmation(Scope::Cgnat))
    );
    assert_eq!(
        p("169.254.1.0/24", d()),
        Err(StartError::NeedsConfirmation(Scope::LinkLocal))
    );
    let ok = p(
        "8.8.8.0/24",
        ScanOptions {
            allow_public: true,
            ..d()
        },
    )
    .unwrap();
    assert_eq!(ok.link, LinkScope::Routed);
    // Size: more than max_hosts needs confirmation, 65,536 is the limit.
    match p("10.1.0.0/16", d()) {
        Err(StartError::TooManyHosts {
            addresses,
            max,
            eta_ms,
        }) => {
            assert_eq!((addresses, max), (65_534, 4096));
            assert!(eta_ms > 60_000);
        }
        other => panic!("{other:?}"),
    }
    assert!(
        p(
            "10.1.0.0/16",
            ScanOptions {
                max_hosts: 65_536,
                ..d()
            }
        )
        .is_ok()
    );
    assert_eq!(
        p(
            "10.0.0.0/15",
            ScanOptions {
                max_hosts: u32::MAX,
                ..d()
            }
        ),
        Err(StartError::TooLarge { addresses: 131_070 })
    );
    assert!(p("10.1.0.0/20", d()).is_ok());
    // An unknown adapter, and no adapters at all.
    let r = plan(
        &*sim,
        &ScanRequest {
            target: Target::Adapter(99),
            ..ScanRequest::default()
        },
    );
    assert_eq!(r, Err(StartError::AdapterNotFound(99)));
    let empty = common::custom(42, false, |net| {
        net.adapter.oper_up = false;
    });
    assert_eq!(
        plan(&*empty, &ScanRequest::default()),
        Err(StartError::NoAdapter)
    );
    // A refused job never sends anything.
    let job = lanring_engine::ScanJob::start(
        sim.clone(),
        ScanRequest {
            target: Target::Range("127.0.0.0/24".parse().unwrap()),
            ..ScanRequest::default()
        },
        Arc::new(|| {}),
    );
    assert!(job.is_err());
    assert!(sim.cmd_log().is_empty());
}

#[test]
fn auto_target_rules() {
    let p = |net: SimNetwork| {
        let sim = SimBackend::new(net, SimOptions::default());
        plan(&sim, &ScanRequest::default()).unwrap()
    };
    // /24 and /22: the whole on-link prefix.
    let a = p(adapter_with([192, 168, 77, 107], 24));
    assert_eq!(a.range.to_string(), "192.168.77.0/24");
    assert_eq!((a.link, a.batches.len()), (LinkScope::OnLink, 1));
    let a = p(adapter_with([192, 168, 77, 107], 22));
    assert_eq!(a.range.to_string(), "192.168.76.0/22");
    assert_eq!(a.batches.len(), 4);
    assert!(a.batches.iter().all(|b| b.onlink));
    // /20: the /24 around our address, with the offer to scan the rest.
    let a = p(adapter_with([10, 0, 5, 7], 20));
    assert_eq!(a.range.to_string(), "10.0.5.0/24");
    assert!(a.notes.contains(&Note::RangeClamped {
        network: "10.0.0.0/20".parse().unwrap(),
        scanned: "10.0.5.0/24".parse().unwrap(),
    }));
    // /31 and /32: routed.
    let a = p(adapter_with([10, 0, 5, 7], 32));
    assert_eq!(
        (a.range.to_string().as_str(), a.link),
        ("10.0.5.0/24", LinkScope::Routed)
    );
    // A tunnel adapter: routed.
    let mut net = adapter_with([10, 8, 0, 2], 24);
    net.adapter.tunnel = true;
    net.adapter.if_type = 131;
    assert_eq!(p(net).link, LinkScope::Routed);
    // The best ranked adapter wins: a gateway-less Hyper-V switch with a
    // lower metric does not.
    let mut net = SimNetwork::demo(42, false);
    let mut vm: Adapter = net.adapter.clone();
    vm.luid = 1;
    vm.if_index = 30;
    vm.friendly_name = "vEthernet (WSL)".into();
    vm.hardware = false;
    vm.gateways.clear();
    vm.metric = 5;
    vm.ipv4 = vec![(Ipv4Addr::new(172, 20, 0, 1), 20)];
    net.other_adapters.push(vm);
    let a = p(net);
    assert_eq!(a.range.to_string(), "192.168.77.0/24");
    // An explicit range picks the adapter whose prefix holds it.
    let sim = SimBackend::new(adapter_with([192, 168, 77, 107], 24), SimOptions::default());
    let a = plan(
        &sim,
        &ScanRequest {
            target: Target::Range("192.168.77.10-20".parse().unwrap()),
            ..ScanRequest::default()
        },
    )
    .unwrap();
    assert_eq!((a.link, a.addresses), (LinkScope::OnLink, 11));
}

#[test]
fn every_unicast_recipient_is_in_range_or_a_dns_server() {
    for seed in [1, 2, 3, 42] {
        let sim = common::demo(seed);
        let (_, _) = run(&sim, ScanRequest::default());
        let net = sim.network();
        let subnet = net.subnet().unwrap();
        let sent: BTreeSet<Ipv4Addr> = unicast_recipients(&sim.cmd_log()).into_iter().collect();
        assert!(sent.len() > 200);
        for ip in sent {
            assert!(subnet.is_host(ip), "{ip}");
        }
    }
}

/// The exclude list is the safety rail typed by the user (M5 audit):
/// any text parses without panicking, every address it names is
/// covered, and one entry that is not an address, range or MAC makes
/// the whole list an error (the GUI then sends nothing at all) instead
/// of being dropped silently.
#[test]
fn exclude_list_parsing_fails_closed() {
    let seeds = [
        "192.168.77.251",
        "192.168.77.251, 10.0.0.0/24;aa:bb:cc:dd:ee:ff",
        "192.168.77.240-250\t192.168.77.1",
        "192.168.77.251\u{A0}",
        "192.168.077.251",
        "printer",
    ];
    let pieces = [
        ".", ",", ";", " ", "/", "-", ":", "\n", "\u{A0}", "251", "0", "255", "256", "a", "ff",
    ];
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..50_000 {
        let mut s = seeds[next() as usize % seeds.len()].to_string();
        for _ in 0..(next() % 4) {
            let mut chars: Vec<char> = s.chars().collect();
            let at = next() as usize % (chars.len() + 1);
            match next() % 3 {
                0 if at < chars.len() => {
                    chars.remove(at);
                }
                _ => {
                    let p = pieces[next() as usize % pieces.len()];
                    for (k, c) in p.chars().enumerate() {
                        chars.insert(at + k, c);
                    }
                }
            }
            s = chars.into_iter().collect();
        }
        let tokens: Vec<&str> = s
            .split([',', ';', ' ', '\t', '\n', '\r'])
            .filter(|t| !t.is_empty())
            .collect();
        match s.parse::<ExcludeList>() {
            Ok(list) => {
                for t in &tokens {
                    if let Ok(ip) = t.parse::<Ipv4Addr>() {
                        assert!(list.contains_ip(ip), "{s:?}: {ip} not covered");
                    }
                }
                assert_eq!(list.ranges.len() + list.macs.len(), tokens.len(), "{s:?}");
            }
            Err(e) => {
                assert!(!tokens.is_empty(), "{s:?}: {e}");
                assert!(e.chars().count() < 100, "{e}");
            }
        }
    }
}
