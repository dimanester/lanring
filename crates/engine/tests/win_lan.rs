//! Real-LAN measurements through `WinBackend` (SPEC.md §7), Windows host
//! only and strictly opt-in: `LANRING_NET_TESTS=lan11` plus
//! `LANRING_EXCLUDE=<ip,…>` (required; the local dev exclude list of
//! hosts that must receive nothing, in the `--exclude` syntax with IP
//! entries only, never committed). Only the on-link /24 of the default
//! adapter is touched, and the test prints aggregate counts only (no
//! addresses or names).
//!
//! Item 11: is an ICMP echo or a UDP datagram dropped when both are
//! queued for the same unresolved neighbor? Round 1 sends both back to
//! back to every address of the /24 without a resolved neighbor entry
//! (even last octet: echo first; odd: NBSTAT first). Packets to dead
//! addresses never leave the PC (ARP fails), so only live hosts receive
//! them. Round 2, a second later, repeats both to the hosts that answered
//! anything in round 1 (now resolved) as the reference: a host that
//! answers a protocol in round 2 but not in round 1 lost that packet in
//! the queue.

#![cfg(windows)]

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use lanring_core::Ipv4Net;
use lanring_core::proto::nbstat;
use lanring_engine::backend::{EchoStatus, NeighborState, UdpKind};
use lanring_engine::{Backend, Cmd, ExcludeList, Reply, WinBackend};

/// Prints `SKIP <test>: <why>` straight to stderr, past the test
/// harness's output capture, so a network test skipped because
/// `LANRING_NET_TESTS` did not reach Windows never passes unnoticed
/// (`scripts/winrun.sh` forwards every `LANRING_*` variable).
fn skip(why: &str) {
    use std::io::Write;
    let t = std::thread::current();
    let name = t.name().unwrap_or("test");
    let _ = writeln!(std::io::stderr().lock(), "SKIP {name}: {why}");
}

#[derive(Default)]
struct Round {
    echo_ok: HashSet<Ipv4Addr>,
    nbstat: HashSet<Ipv4Addr>,
}

/// Collects echo and NBSTAT answers for `secs` seconds.
fn collect(b: &WinBackend, secs: u64, round: &mut Round, asked: &HashSet<Ipv4Addr>) {
    let end = b.now_us() + secs * 1_000_000;
    while b.now_us() < end {
        match b.next(end) {
            Some(Reply::Echo(e)) if e.status == EchoStatus::Ok && asked.contains(&e.ip) => {
                round.echo_ok.insert(e.ip);
            }
            Some(Reply::Udp(u)) if u.kind == UdpKind::Nbns && asked.contains(u.from.ip()) => {
                round.nbstat.insert(*u.from.ip());
            }
            _ => {}
        }
    }
}

fn send_pair(b: &WinBackend, ip: Ipv4Addr, echo_first: bool, token: u64, sent: &mut Vec<Cmd>) {
    let ping = Cmd::Ping {
        ip,
        timeout_ms: 1000,
        token,
    };
    let udp = Cmd::Udp {
        kind: UdpKind::Nbns,
        to: SocketAddrV4::new(ip, nbstat::PORT),
        payload: nbstat::request(u16::try_from(token & 0x7FFF).unwrap_or(1)).to_vec(),
    };
    let pair = if echo_first { [ping, udp] } else { [udp, ping] };
    for c in pair {
        sent.push(c.clone());
        b.submit(c);
    }
}

#[test]
fn item11_icmp_and_udp_to_an_unresolved_neighbor() {
    if std::env::var("LANRING_NET_TESTS").ok().as_deref() != Some("lan11") {
        skip("a measurement: set LANRING_NET_TESTS=lan11 and LANRING_EXCLUDE");
        return;
    }
    let exclude: ExcludeList = std::env::var("LANRING_EXCLUDE")
        .expect("LANRING_EXCLUDE is required for LAN measurements")
        .parse()
        .expect("LANRING_EXCLUDE parses");
    assert!(!exclude.is_empty(), "LANRING_EXCLUDE is empty");
    // Targets are checked by address before anything is sent; a MAC entry
    // would only match afterwards, so it is refused rather than ignored.
    assert!(
        exclude.macs.is_empty(),
        "LANRING_EXCLUDE: list IP addresses, MAC entries are not honored here"
    );
    let adapters = lanring_win::adapters::adapters().expect("adapters");
    let ad = adapters[*lanring_win::adapters::rank(&adapters)
        .first()
        .expect("an adapter")]
    .clone();
    let (own, prefix) = *ad.ipv4.first().expect("IPv4");
    assert_eq!(prefix, 24, "only a /24 home LAN is measured");
    let net = Ipv4Net::new(own, 24);
    let gateway: HashSet<Ipv4Addr> = ad.gateways.iter().copied().collect();
    let rows = lanring_win::neighbors::neighbors(Some(ad.if_index)).expect("neighbors");
    let resolved: HashSet<Ipv4Addr> = rows
        .iter()
        .filter(|r| {
            r.mac.is_some()
                && matches!(
                    r.state,
                    NeighborState::Reachable
                        | NeighborState::Stale
                        | NeighborState::Delay
                        | NeighborState::Probe
                        | NeighborState::Permanent
                )
        })
        .map(|r| r.ip)
        .collect();
    let candidates: Vec<Ipv4Addr> = net
        .hosts()
        .filter(|ip| {
            *ip != own
                && !gateway.contains(ip)
                && !resolved.contains(ip)
                && !exclude.contains_ip(*ip)
        })
        .collect();
    let asked: HashSet<Ipv4Addr> = candidates.iter().copied().collect();

    let b = WinBackend::new();
    b.submit(Cmd::Begin {
        if_index: ad.if_index,
        source: Some(own),
        multicast_if: Some(own),
    });
    let mut sent = Vec::new();
    for (n, ip) in candidates.iter().enumerate() {
        send_pair(
            &b,
            *ip,
            ip.octets()[3].is_multiple_of(2),
            n as u64 + 1,
            &mut sent,
        );
    }
    let mut r1 = Round::default();
    collect(&b, 3, &mut r1, &asked);

    // Round 2: the hosts that answered anything, now resolved.
    std::thread::sleep(Duration::from_millis(500));
    let live: Vec<Ipv4Addr> = candidates
        .iter()
        .copied()
        .filter(|ip| r1.echo_ok.contains(ip) || r1.nbstat.contains(ip))
        .collect();
    for (n, ip) in live.iter().enumerate() {
        send_pair(&b, *ip, true, 10_000 + n as u64, &mut sent);
    }
    let mut r2 = Round::default();
    collect(&b, 3, &mut r2, &asked);

    // Nothing went to an excluded host.
    for c in &sent {
        for ip in c.recipients() {
            assert!(
                !exclude.contains_ip(ip),
                "a command reached an excluded host"
            );
        }
    }

    let count = |set: &HashSet<Ipv4Addr>, f: &dyn Fn(&Ipv4Addr) -> bool| {
        set.iter().filter(|ip| f(ip)).count()
    };
    for (label, echo_first) in [("echo first", true), ("nbstat first", false)] {
        let mine = |ip: &Ipv4Addr| (ip.octets()[3].is_multiple_of(2)) == echo_first;
        let cands = candidates.iter().filter(|ip| mine(ip)).count();
        // Hosts that answer each protocol when resolved (reference).
        let ref_echo: HashSet<Ipv4Addr> = r2.echo_ok.iter().copied().filter(|i| mine(i)).collect();
        let ref_nb: HashSet<Ipv4Addr> = r2.nbstat.iter().copied().filter(|i| mine(i)).collect();
        let echo_lost = count(&ref_echo, &|ip| !r1.echo_ok.contains(ip));
        let nb_lost = count(&ref_nb, &|ip| !r1.nbstat.contains(ip));
        let both_ref = count(&ref_echo, &|ip| ref_nb.contains(ip));
        let both_r1 = count(&ref_echo, &|ip| {
            ref_nb.contains(ip) && r1.echo_ok.contains(ip) && r1.nbstat.contains(ip)
        });
        println!(
            "item11 {label}: unresolved candidates {cands}; round1 echo ok {}, nbstat {}; \
             reference (resolved) echo {}, nbstat {}, both {}; round1 both {}; \
             echo lost when queued {echo_lost}, nbstat lost when queued {nb_lost}",
            count(&r1.echo_ok, &mine),
            count(&r1.nbstat, &mine),
            ref_echo.len(),
            ref_nb.len(),
            both_ref,
            both_r1,
        );
    }
    println!(
        "item11 totals: resolved rows before {}, candidates {}, commands {}",
        resolved.len(),
        candidates.len(),
        sent.len()
    );
}
