//! Windows host tests for `icmp::Pinger` (agent A1).
//!
//! Everything that sends packets is opt-in:
//!
//! * `LANRING_NET_TESTS=1`: loopback (127.0.0.0/8) and this PC's own IP;
//! * `LANRING_NET_TESTS=lan`: also one echo to the default gateway, and,
//!   when `LANRING_TEST_DEAD_IP` names an unused address of the local
//!   subnet (absent from the neighbor table), echoes to that address to
//!   check timeouts. These tests require the local dev exclude list
//!   `LANRING_EXCLUDE` (hosts that must receive nothing, see
//!   `common/dev_exclude.rs`; never committed) and send nothing to a
//!   listed address.
//!
//! Run: `LANRING_WIN_FIXED=1 LANRING_NET_TESTS=1 WSLENV=$WSLENV:LANRING_NET_TESTS cargo test --target x86_64-pc-windows-gnu -p lanring-win --test a1_icmp`
#![cfg(windows)]

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use lanring_win::adapters;
use lanring_win::icmp::{EchoReply, EchoStatus, Pinger};
use lanring_win::neighbors;

#[path = "common/dev_exclude.rs"]
mod dev_exclude;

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

fn net() -> bool {
    matches!(
        std::env::var("LANRING_NET_TESTS").as_deref(),
        Ok("1") | Ok("lan")
    )
}

fn lan() -> bool {
    std::env::var("LANRING_NET_TESTS").as_deref() == Ok("lan")
}

/// Skips the calling test (prints why) unless `cond`.
macro_rules! require {
    ($cond:expr, $why:expr) => {
        if !$cond {
            skip($why);
            return;
        }
    };
}

fn pinger(max: usize) -> (Pinger, Receiver<EchoReply>) {
    let (tx, rx) = mpsc::channel();
    (Pinger::new(None, max, tx).expect("IcmpCreateFile"), rx)
}

/// The ranked best adapter's first routable IPv4 address and gateway.
fn own_ip_and_gateway() -> (Ipv4Addr, Option<Ipv4Addr>) {
    let list = adapters::adapters().expect("adapters");
    let order = adapters::rank(&list);
    let a = &list[order[0]];
    let ip = a
        .ipv4
        .iter()
        .map(|(ip, _)| *ip)
        .find(|ip| !ip.is_link_local())
        .expect("routable address");
    (ip, a.gateways.first().copied())
}

/// The local dev exclude list; LAN tests do not run without it.
fn lan_exclude() -> dev_exclude::DevExclude {
    dev_exclude::required().unwrap_or_else(|e| panic!("{e}"))
}

/// The unused LAN address for timeout tests, validated: on-link, not on
/// `LANRING_EXCLUDE`, not this PC or the gateway, and without a resolved
/// neighbor entry.
fn dead_ip() -> Option<Ipv4Addr> {
    let ip: Ipv4Addr = std::env::var("LANRING_TEST_DEAD_IP").ok()?.parse().ok()?;
    assert!(
        !lan_exclude().contains(ip),
        "the dead address is listed in LANRING_EXCLUDE"
    );
    let (own, gw) = own_ip_and_gateway();
    assert!(ip != own && Some(ip) != gw, "not this PC or the gateway");
    let list = adapters::adapters().expect("adapters");
    assert!(
        list.iter().any(|a| a.oper_up && a.is_on_link(ip)),
        "the dead address must be on-link"
    );
    let resolved = neighbors::neighbors(None)
        .expect("neighbors")
        .into_iter()
        .any(|n| n.ip == ip && n.mac.is_some());
    assert!(!resolved, "the dead address has a neighbor entry: in use");
    Some(ip)
}

#[test]
fn loopback_echo_ok_with_ttl() {
    require!(net(), "set LANRING_NET_TESTS=1");
    let (p, rx) = pinger(16);
    let t = Instant::now();
    p.ping(Ipv4Addr::LOCALHOST, 1000, 42);
    let r = rx.recv_timeout(Duration::from_secs(2)).expect("a reply");
    assert_eq!(r.ip, Ipv4Addr::LOCALHOST);
    assert_eq!(r.token, 42);
    assert_eq!(r.status, EchoStatus::Ok);
    assert!(r.rtt_ms < 50, "{r:?}");
    assert!(r.ttl > 0, "{r:?}");
    assert!(t.elapsed() < Duration::from_millis(500));
    assert_eq!(p.outstanding(), 0);
    p.close();
}

#[test]
fn own_ip_with_explicit_source() {
    require!(net(), "set LANRING_NET_TESTS=1");
    let (own, _) = own_ip_and_gateway();
    let (tx, rx) = mpsc::channel();
    let p = Pinger::new(Some(own), 4, tx).expect("IcmpCreateFile");
    p.ping(own, 1000, 1);
    let r = rx.recv_timeout(Duration::from_secs(2)).expect("a reply");
    assert_eq!(r.status, EchoStatus::Ok, "{r:?}");
    // A source on another interface than the route to the target fails
    // at once (measured: ERROR_INVALID_NETNAME, 1214) instead of hanging.
    p.ping(Ipv4Addr::LOCALHOST, 1000, 2);
    let r = rx.recv_timeout(Duration::from_secs(2)).expect("a reply");
    assert_eq!(r.token, 2);
    assert!(!r.status.is_ok(), "{r:?}");
    p.close();
}

/// Synchronous failures mixed with real echoes on a small slab (M5
/// audit): a failed slot is held until the next alertable wait, then
/// reused, so 40 requests through 4 slots still give exactly one reply
/// each, with the right status, and nothing stays outstanding.
#[test]
fn sync_failures_and_replies_share_few_slots() {
    require!(net(), "set LANRING_NET_TESTS=1");
    let (own, _) = own_ip_and_gateway();
    let (tx, rx) = mpsc::channel();
    let p = Pinger::new(Some(own), 4, tx).expect("IcmpCreateFile");
    for token in 0..40u64 {
        // Odd tokens go to loopback from the adapter's source: refused
        // at once (1214); even ones to the own IP answer.
        let ip = if token % 2 == 0 {
            own
        } else {
            Ipv4Addr::LOCALHOST
        };
        p.ping(ip, 1000, token);
    }
    let mut seen = BTreeSet::new();
    while seen.len() < 40 {
        let r = rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|_| panic!("only {} of 40 replies", seen.len()));
        assert!(seen.insert(r.token), "token {} twice", r.token);
        assert_eq!(r.status.is_ok(), r.token % 2 == 0, "{r:?}");
    }
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    assert_eq!(p.outstanding(), 0);
    p.close();
}

#[test]
fn loopback_burst_beyond_slot_count() {
    require!(net(), "set LANRING_NET_TESTS=1");
    // 1024 requests through 256 slots: the rest queue and still complete.
    let (p, rx) = pinger(256);
    let n = 1024u64;
    for i in 0..n {
        let k = i as u32;
        p.ping(
            Ipv4Addr::new(127, 0, (k / 254) as u8, (k % 254 + 1) as u8),
            1000,
            i,
        );
    }
    let mut tokens = BTreeSet::new();
    for _ in 0..n {
        let r = rx.recv_timeout(Duration::from_secs(5)).expect("a reply");
        assert_eq!(r.status, EchoStatus::Ok, "{r:?}");
        assert!(tokens.insert(r.token), "duplicate reply {r:?}");
    }
    assert_eq!(tokens.len() as u64, n);
    assert_eq!(p.outstanding(), 0);
    p.close();
}

#[test]
fn drop_with_queued_and_pending_requests() {
    require!(net(), "set LANRING_NET_TESTS=1");
    let (p, rx) = pinger(8);
    for i in 0..500u64 {
        p.ping(Ipv4Addr::new(127, 0, 0, 1 + (i % 200) as u8), 1000, i);
    }
    // Wait until the worker is busy (the first reply is in), so the drop
    // finds both queued and in-flight requests.
    rx.recv_timeout(Duration::from_secs(2))
        .expect("first reply");
    drop(p);
    // The worker drains and exits: the reply channel disconnects soon, with
    // at most one reply per request.
    let t = Instant::now();
    let mut got = 1;
    loop {
        match rx.recv_timeout(Duration::from_secs(3)) {
            Ok(_) => got += 1,
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => panic!("worker did not exit"),
        }
    }
    assert!(got <= 500);
    assert!(t.elapsed() < Duration::from_secs(3));
    println!("drop: {got} of 500 replies delivered before the stop");
}

#[test]
fn cancel_queued_discards_unsent_requests() {
    require!(net(), "set LANRING_NET_TESTS=1");
    // A bounded channel works as the sink too (the engine's inbound
    // sync_channel).
    let (tx, rx) = mpsc::sync_channel(1024);
    let p = Pinger::new(None, 4, tx).expect("IcmpCreateFile");
    for i in 0..500u64 {
        p.ping(Ipv4Addr::new(127, 0, 0, 1 + (i % 200) as u8), 1000, i);
    }
    p.cancel_queued();
    // At most the requests already in flight (or sent before the cancel
    // was seen) report; the rest are discarded and uncounted.
    let t = Instant::now();
    while p.outstanding() > 0 && t.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(p.outstanding(), 0);
    let mut got = 0;
    while rx.try_recv().is_ok() {
        got += 1;
    }
    assert!(got < 500, "{got} replies: nothing was discarded");
    // Requests after the cancel run normally.
    p.ping(Ipv4Addr::LOCALHOST, 1000, 9999);
    let r = rx.recv_timeout(Duration::from_secs(2)).expect("a reply");
    assert_eq!(r.token, 9999);
    assert_eq!(r.status, EchoStatus::Ok, "{r:?}");
    println!("cancel_queued: {got} of 500 replies delivered");
    p.close();
}

#[test]
fn gateway_echo() {
    require!(lan(), "set LANRING_NET_TESTS=lan");
    let exclude = lan_exclude();
    let (_, gw) = own_ip_and_gateway();
    let Some(gw) = gw else {
        skip("no gateway");
        return;
    };
    if exclude.contains(gw) {
        skip("the gateway is listed in LANRING_EXCLUDE");
        return;
    }
    let (p, rx) = pinger(4);
    p.ping(gw, 1000, 7);
    let r = rx.recv_timeout(Duration::from_secs(3)).expect("a reply");
    assert_eq!(r.status, EchoStatus::Ok, "{r:?}");
    println!("gateway rtt {} ms ttl {}", r.rtt_ms, r.ttl);
    p.close();
}

#[test]
fn dead_address_times_out_near_the_timeout() {
    require!(lan(), "set LANRING_NET_TESTS=lan");
    lan_exclude();
    let Some(dead) = dead_ip() else {
        skip("set LANRING_TEST_DEAD_IP to an unused on-link address");
        return;
    };
    let (p, rx) = pinger(4);
    for timeout in [500u32, 1000] {
        let t = Instant::now();
        p.ping(dead, timeout, u64::from(timeout));
        let r = rx.recv_timeout(Duration::from_secs(5)).expect("a reply");
        let ms = t.elapsed().as_millis();
        assert_eq!(r.token, u64::from(timeout));
        assert!(
            matches!(r.status, EchoStatus::TimedOut | EchoStatus::DestUnreachable),
            "{r:?}"
        );
        // Never (much) later than asked; ARP failure may end it earlier.
        assert!(ms <= u128::from(timeout) + 100, "{timeout} ms -> {ms} ms");
        println!(
            "dead address, timeout {timeout} ms: {:?} after {ms} ms",
            r.status
        );
    }
    // Dropping with a request pending on the dead address: the worker
    // waits for the kernel (bounded by timeout + margin), then exits.
    p.ping(dead, 1000, 99);
    std::thread::sleep(Duration::from_millis(50));
    let t = Instant::now();
    p.close();
    let waited = t.elapsed();
    assert!(waited < Duration::from_millis(1600), "{waited:?}");
    let r = rx
        .recv_timeout(Duration::from_secs(1))
        .expect("the pending reply");
    assert_eq!(r.token, 99);
    assert!(!r.status.is_ok());
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(1)),
        Err(RecvTimeoutError::Disconnected)
    ));
}
