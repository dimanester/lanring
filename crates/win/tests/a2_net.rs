//! Windows host tests for `wsa`, `udp`, `tcp`, `dns`, `http`, `wol`
//! (SPEC.md §7). Opt-in: `LANRING_NET_TESTS=1` (loopback and this PC's own
//! IP) or `=lan` (also the DNS PTR to the LAN's server and the Wake-on-LAN
//! send). Without it every test returns
//! at once. Run with `LANRING_WIN_FIXED=1` so the exe path stays stable for
//! the firewall-rule checks:
//!
//! ```text
//! LANRING_WIN_FIXED=1 LANRING_NET_TESTS=1 WSLENV=$WSLENV:LANRING_NET_TESTS \
//!   cargo test --target x86_64-pc-windows-gnu -p lanring-win --test a2_net -- --nocapture
//! ```
//!
//! Network safety: TCP only to 127.0.0.0/8; UDP to 127.0.0.1 and this PC's
//! own IPv4 (NBSTAT); with `=lan` only, one DNS PTR query to the adapter's
//! DNS server when it is a private address and not on the local dev
//! exclude list `LANRING_EXCLUDE` (required for `=lan`, see
//! `common/dev_exclude.rs`; never committed); WoL only to
//! 127.255.255.255. Nothing here prints addresses or names.
#![cfg(windows)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, UdpSocket};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use lanring_win::dns::{self, PtrResolver};
use lanring_win::http;
use lanring_win::tcp::{PortState, RtoMode, TcpProber, TcpResult};
use lanring_win::udp::{UdpEndpoint, UdpKind, UdpReply};
use lanring_win::{adapters, wol, wsa};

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

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// The opt-in level: `None` = skip, `Some(false)` = loopback/own IP,
/// `Some(true)` = also LAN tests.
fn level() -> Option<bool> {
    match std::env::var("LANRING_NET_TESTS").ok()?.as_str() {
        "1" => Some(false),
        "lan" => Some(true),
        _ => None,
    }
}

macro_rules! require_net {
    () => {
        if level().is_none() {
            skip("set LANRING_NET_TESTS=1");
            return;
        }
    };
}

/// A loopback listener on an ephemeral port (test only).
fn loopback_listener() -> TcpListener {
    TcpListener::bind((LOOPBACK, 0)).unwrap() // net-rules: allow (test)
}

/// A loopback port that is (very likely) closed: a listener's port after
/// the listener is gone.
fn closed_port() -> u16 {
    let l = loopback_listener();
    let port = l.local_addr().unwrap().port();
    drop(l);
    port
}

/// This PC's own IPv4 address, interface index and DNS servers, from the
/// best-ranked adapter.
fn own_adapter() -> Option<(Ipv4Addr, u32, Vec<Ipv4Addr>)> {
    let list = adapters::adapters().ok()?;
    let best = adapters::rank(&list).into_iter().next()?;
    let a = list.get(best)?;
    let ip = a.ipv4.first()?.0;
    Some((ip, a.if_index, a.dns.clone()))
}

fn collect_tcp(rx: &mpsc::Receiver<TcpResult>, n: usize, within: Duration) -> Vec<TcpResult> {
    let end = Instant::now() + within;
    let mut out = Vec::new();
    while out.len() < n {
        let left = end.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(r) => out.push(r),
            Err(_) => break,
        }
    }
    out
}

fn median(mut v: Vec<f32>) -> f32 {
    v.sort_by(|a, b| a.total_cmp(b));
    v.get(v.len() / 2).copied().unwrap_or(f32::NAN)
}

#[test]
fn tcp_closed_port_loopback_with_and_without_rto_ioctl() {
    require_net!();
    let port = closed_port();
    for (label, mode, timeout) in [
        (
            "rto-ioctl rtt=0",
            RtoMode::NoSynRetransmissions { rtt: 0 },
            3000,
        ),
        (
            "rto-ioctl rtt=unspecified",
            RtoMode::NoSynRetransmissions {
                rtt: wsa::TCP_UNSPECIFIED_RTT,
            },
            3000,
        ),
        ("no ioctl", RtoMode::Off, 5000),
    ] {
        let (tx, rx) = mpsc::channel();
        let p = TcpProber::with_rto(16, mode, tx).unwrap();
        let mut rtts = Vec::new();
        for i in 0..3 {
            p.probe(LOOPBACK, port, timeout, i);
            let r = collect_tcp(&rx, 1, Duration::from_millis(u64::from(timeout) + 2000));
            let r = r.first().expect("a result");
            assert_eq!(r.state, PortState::Closed, "{label}: {r:?}");
            rtts.push(r.rtt_ms);
        }
        eprintln!(
            "measure: tcp closed 127.0.0.1 [{label}] supported={:?} rst_ms={:?} median={:.1}",
            p.rto_ioctl_supported(),
            rtts,
            median(rtts.clone())
        );
        if mode != RtoMode::Off {
            assert_eq!(p.rto_ioctl_supported(), Some(true), "{label}");
        } else {
            assert_eq!(p.rto_ioctl_supported(), None);
        }
    }
}

#[test]
fn tcp_open_port_via_loopback_listener() {
    require_net!();
    let l = loopback_listener();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    let p = TcpProber::new(8, tx).unwrap();
    p.probe(LOOPBACK, port, 1000, 7);
    let r = collect_tcp(&rx, 1, Duration::from_secs(3));
    let r = r.first().expect("a result");
    assert_eq!(r.state, PortState::Open, "{r:?}");
    assert_eq!((r.ip, r.port, r.token), (LOOPBACK, port, 7));
    eprintln!("measure: tcp open 127.0.0.1 connect_ms={:.2}", r.rtt_ms);
}

#[test]
fn tcp_256_parallel_probes_on_loopback_complete() {
    require_net!();
    let l = loopback_listener();
    l.set_nonblocking(true).unwrap();
    let open = l.local_addr().unwrap().port();
    let closed = closed_port();
    // Accept and drop continuously so the backlog never fills.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    let acceptor = std::thread::spawn(move || {
        while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
            match l.accept() {
                Ok(_) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    });
    let (tx, rx) = mpsc::channel();
    let p = TcpProber::new(256, tx).unwrap();
    let n = 300u64; // more than the socket cap: the rest queues
    let t0 = Instant::now();
    for i in 0..n {
        // Even tokens to the open port on 127.0.0.1, odd ones to the
        // closed port on 127.0.0.2.. (any 127/8 address is loopback).
        if i % 2 == 0 {
            p.probe(LOOPBACK, open, 3000, i);
        } else {
            let ip = Ipv4Addr::new(127, 0, 0, 2 + (i % 200) as u8);
            p.probe(ip, closed, 3000, i);
        }
    }
    let res = collect_tcp(&rx, n as usize, Duration::from_secs(20));
    let elapsed = t0.elapsed();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    acceptor.join().unwrap();
    assert_eq!(res.len(), n as usize, "every probe yields one result");
    let mut tokens: Vec<u64> = res.iter().map(|r| r.token).collect();
    tokens.sort();
    tokens.dedup();
    assert_eq!(tokens.len(), n as usize);
    let open_ok = res
        .iter()
        .filter(|r| r.token % 2 == 0 && r.state == PortState::Open)
        .count();
    let closed_ok = res
        .iter()
        .filter(|r| r.token % 2 == 1 && r.state == PortState::Closed)
        .count();
    eprintln!(
        "measure: tcp {n} probes (cap 256) total_ms={} open={open_ok}/150 closed={closed_ok}/150 other={}",
        elapsed.as_millis(),
        n as usize - open_ok - closed_ok
    );
    assert!(open_ok >= 140, "open {open_ok}");
    assert!(closed_ok >= 140, "closed {closed_ok}");
}

#[test]
fn tcp_cancel_all_drops_in_flight() {
    require_net!();
    let (tx, rx) = mpsc::channel();
    // RTO ioctl off: a closed loopback port then takes ~2 s, long enough
    // to cancel in flight.
    let p = TcpProber::with_rto(8, RtoMode::Off, tx).unwrap();
    let port = closed_port();
    for i in 0..4 {
        p.probe(LOOPBACK, port, 5000, i);
    }
    std::thread::sleep(Duration::from_millis(100));
    p.cancel_all();
    let r = collect_tcp(&rx, 1, Duration::from_millis(3000));
    assert!(r.is_empty(), "cancelled probes report nothing: {r:?}");
    // The prober still works afterwards.
    let l = loopback_listener();
    p.probe(LOOPBACK, l.local_addr().unwrap().port(), 1000, 99);
    let r = collect_tcp(&rx, 1, Duration::from_secs(3));
    assert_eq!(
        r.first().map(|r| (r.token, r.state)),
        Some((99, PortState::Open))
    );
}

#[test]
fn fd_set_256_with_select() {
    require_net!();
    let closed = closed_port();
    let socks: Vec<UdpSocket> = (0..256)
        .map(|_| {
            let s = wsa::udp_socket().unwrap();
            wsa::set_udp_connreset(&s, false).unwrap();
            // The first send binds the socket implicitly.
            s.send_to(b"x", (LOOPBACK, closed)).unwrap();
            s
        })
        .collect();
    let mut write = wsa::FdSet::<256>::new();
    for s in &socks {
        assert!(write.insert(s));
    }
    assert!(!write.insert_raw(usize::MAX - 1), "full at 256");
    let n = wsa::select(None, Some(&mut write), None, Duration::from_millis(500)).unwrap();
    assert_eq!(n, 256, "every UDP socket is writable");
    assert_eq!(write.len(), 256);

    // One datagram to socket #200: only it becomes readable.
    let target = match socks[200].local_addr().unwrap() {
        SocketAddr::V4(a) => SocketAddrV4::new(LOOPBACK, a.port()),
        SocketAddr::V6(_) => unreachable!(),
    };
    socks[0].send_to(b"ping", target).unwrap();
    let mut read = wsa::FdSet::<256>::new();
    for s in &socks {
        read.insert(s);
    }
    let n = wsa::select(Some(&mut read), None, None, Duration::from_secs(1)).unwrap();
    assert_eq!(n, 1);
    assert!(read.contains(&socks[200]));
    assert!(!read.contains(&socks[0]));
}

fn recv_reply(rx: &mpsc::Receiver<UdpReply>, within: Duration) -> Option<UdpReply> {
    rx.recv_timeout(within).ok()
}

#[test]
fn udp_endpoint_survives_port_unreachable_and_drops_oversized() {
    require_net!();
    let (tx, rx) = mpsc::channel();
    let ep = UdpEndpoint::new(&[UdpKind::Nbns, UdpKind::Other(1)], None, tx).unwrap();
    assert_eq!(
        ep.local_addr(UdpKind::Other(1)),
        None,
        "unbound before the first send"
    );
    let closed = closed_port();
    // Port unreachable comes back as ICMP; the endpoint must not care.
    for _ in 0..3 {
        ep.send(
            UdpKind::Other(1),
            SocketAddrV4::new(LOOPBACK, closed),
            b"hello",
        )
        .unwrap();
    }
    let local = ep.local_addr(UdpKind::Other(1)).expect("bound by the send");
    assert_eq!(
        *local.ip(),
        Ipv4Addr::UNSPECIFIED,
        "implicit bind = 0.0.0.0"
    );
    std::thread::sleep(Duration::from_millis(100));

    // A peer (also implicitly bound) talks to the endpoint.
    let peer = wsa::udp_socket().unwrap();
    wsa::set_udp_connreset(&peer, false).unwrap();
    peer.send_to(b"bind", (LOOPBACK, closed)).unwrap();
    let to_ep = SocketAddrV4::new(LOOPBACK, local.port());
    peer.send_to(&vec![0xAB; 10_000], to_ep).unwrap(); // oversized: dropped
    peer.send_to(b"reply", to_ep).unwrap();
    let r = recv_reply(&rx, Duration::from_secs(2)).expect("reply delivered");
    assert_eq!(r.kind, UdpKind::Other(1));
    assert_eq!(r.bytes, b"reply");
    assert_eq!(*r.from.ip(), LOOPBACK);
    assert_eq!(ep.dropped(), 1, "the 10000-byte datagram was dropped");

    // Endpoint -> peer works too.
    let peer_addr = match peer.local_addr().unwrap() {
        SocketAddr::V4(a) => SocketAddrV4::new(LOOPBACK, a.port()),
        SocketAddr::V6(_) => unreachable!(),
    };
    ep.send(UdpKind::Other(1), peer_addr, b"to-peer").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = peer.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"to-peer");
    assert!(
        ep.send(UdpKind::Mdns, peer_addr, b"x").is_err(),
        "unknown kind"
    );
    drop(ep); // joins the receive thread
}

/// The 50-byte NBSTAT request of SPEC.md §1.1, built here (the crate does
/// not depend on lanring-core).
fn nbstat_request(trn_id: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(50);
    q.extend_from_slice(&trn_id.to_be_bytes());
    q.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    q.push(0x20);
    q.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    q.push(0x00);
    q.extend_from_slice(&[0x00, 0x21, 0x00, 0x01]);
    q
}

/// The NetBIOS names in an NBSTAT response (15-byte names, trimmed).
fn nbstat_names(reply: &[u8]) -> Vec<Vec<u8>> {
    // header 12 + name 34 + type 2 + class 2 + ttl 4 + rdlength 2
    let Some(&num) = reply.get(56) else {
        return Vec::new();
    };
    (0..num as usize)
        .filter_map(|i| reply.get(57 + i * 18..57 + i * 18 + 15))
        .map(|n| {
            n.iter()
                .copied()
                .rev()
                .skip_while(|&b| b == b' ')
                .collect::<Vec<u8>>()
        })
        .map(|mut n| {
            n.reverse();
            n
        })
        .collect()
}

#[test]
fn nbstat_to_own_ip_returns_computer_name() {
    require_net!();
    let Some((own, _, _)) = own_adapter() else {
        skip("no adapter with IPv4");
        return;
    };
    assert!(
        !dev_exclude::optional()
            .unwrap_or_else(|e| panic!("{e}"))
            .contains(own),
        "the own address is listed in LANRING_EXCLUDE"
    );
    let (tx, rx) = mpsc::channel();
    let ep = UdpEndpoint::new(&[UdpKind::Nbns], None, tx).unwrap();
    let q = nbstat_request(0x4c52);
    assert_eq!(q.len(), 50);
    let t0 = Instant::now();
    ep.send(UdpKind::Nbns, SocketAddrV4::new(own, 137), &q)
        .unwrap();
    let mut reply = None;
    while t0.elapsed() < Duration::from_secs(2) {
        if let Some(r) = recv_reply(&rx, Duration::from_millis(200))
            && r.from == SocketAddrV4::new(own, 137)
        {
            reply = Some(r);
            break;
        }
    }
    let Some(r) = reply else {
        // On the author's PC `nbtstat -A <own IP>` gets no answer either:
        // NetBT does not answer NBSTAT sent to itself there.
        eprintln!(
            "measure: nbstat own-ip reply=none (NetBT does not answer itself, or NetBIOS over TCP/IP is off)"
        );
        return;
    };
    let want = std::env::var("COMPUTERNAME")
        .unwrap_or_else(|_| adapters::computer_name())
        .to_uppercase();
    let want: Vec<u8> = want.bytes().take(15).collect();
    let names = nbstat_names(&r.bytes);
    eprintln!(
        "measure: nbstat own-ip reply_ms={} bytes={} names={}",
        t0.elapsed().as_millis(),
        r.bytes.len(),
        names.len()
    );
    assert_eq!(r.bytes.get(..2), Some(&[0x4c, 0x52][..]), "TRN_ID echoed");
    assert!(names.contains(&want), "the name table holds %COMPUTERNAME%");
}

fn is_private(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local()
}

#[test]
fn dns_ptr_own_ip_and_cancel() {
    require_net!();
    let (tx, rx) = mpsc::channel();
    let r = PtrResolver::new(tx).unwrap();

    // 1. 127.0.0.1 via a server that does not exist (127.0.0.1): the DNS
    //    client answers "localhost" itself, synchronously.
    let t0 = Instant::now();
    r.query(LOOPBACK, &[LOOPBACK], 0, 300, 1).unwrap();
    let res = rx.recv_timeout(Duration::from_secs(3)).expect("a result");
    eprintln!(
        "measure: dns ptr 127.0.0.1 via server 127.0.0.1 (answered locally) status={} ms={}",
        res.status,
        t0.elapsed().as_millis()
    );
    assert_eq!(res.token, 1);
    assert!(t0.elapsed() < Duration::from_millis(1500));

    // 2. cancel_all: every pending query is reported as cancelled.
    // (A loopback server answers with an ICMP port unreachable within
    // about a millisecond, so cancel_all races with the completions.)
    for t in 10..42 {
        r.query(Ipv4Addr::new(127, 0, 0, 2), &[LOOPBACK], 0, 10_000, t)
            .unwrap();
    }
    let t1 = Instant::now();
    r.cancel_all();
    let mut got = Vec::new();
    while got.len() < 32 {
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(x) => got.push(x),
            Err(_) => break,
        }
    }
    assert_eq!(got.len(), 32, "{got:?}");
    assert!(got.iter().all(|x| x.name.is_none()));
    let cancelled = got
        .iter()
        .filter(|x| x.status == dns::STATUS_CANCELLED)
        .count();
    eprintln!(
        "measure: dns cancel_all 32 queries ms={} cancelled={cancelled} completed_first={}",
        t1.elapsed().as_millis(),
        32 - cancelled
    );
    let wait = Instant::now();
    while r.pending() > 0 && wait.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    eprintln!(
        "measure: dns callbacks after cancel done_ms={} pending={}",
        wait.elapsed().as_millis(),
        r.pending()
    );

    // 3. Own IP against the adapter's DNS server (private ones only):
    //    the one packet of this test that leaves the PC, so only with
    //    `LANRING_NET_TESTS=lan` (`=1` stays on loopback and the own IP).
    if level() != Some(true) {
        skip("step 3 (a DNS PTR to the LAN's server) needs LANRING_NET_TESTS=lan");
        return;
    }
    let exclude = dev_exclude::required().unwrap_or_else(|e| panic!("{e}"));
    let Some((own, if_index, servers)) = own_adapter() else {
        skip("no adapter with IPv4");
        return;
    };
    let servers: Vec<Ipv4Addr> = servers
        .into_iter()
        .filter(|s| is_private(*s) && !exclude.contains(*s))
        .collect();
    if servers.is_empty() {
        eprintln!("measure: dns ptr own-ip skipped (no private DNS server)");
        return;
    }
    let t2 = Instant::now();
    r.query(own, &servers[..1], if_index, 2000, 2).unwrap();
    let res = rx.recv_timeout(Duration::from_secs(4)).expect("a result");
    assert_eq!(res.token, 2);
    eprintln!(
        "measure: dns ptr own-ip status={} answered={} ms={} if_index_refused={}",
        res.status,
        res.name.is_some(),
        t2.elapsed().as_millis(),
        r.interface_index_refused()
    );
    assert_eq!(dns::ptr_name(own).matches('.').count(), 5);
}

/// Serves one canned response on a loopback listener; returns the port
/// and a handle yielding the request bytes.
fn serve_once(response: &'static [u8]) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
    let l = loopback_listener();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut req = Vec::new();
        let mut buf = [0u8; 1024];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => req.extend_from_slice(&buf[..n]),
            }
        }
        let _ = s.write_all(response);
        req
    });
    (port, h)
}

const RESPONSE: &[u8] =
    b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\nServer: test\r\n\r\n<html><title>Loopback</title></html>";

#[test]
fn http_get_from_loopback_listener() {
    require_net!();
    let (port, h) = serve_once(RESPONSE);
    let t0 = Instant::now();
    let got = http::http_get(
        LOOPBACK,
        port,
        "/",
        Duration::from_millis(400),
        Duration::from_secs(2),
        64 * 1024,
    )
    .unwrap();
    let req = h.join().unwrap();
    assert_eq!(got, RESPONSE);
    assert_eq!(req, http::request_bytes(LOOPBACK, port, "/"));
    eprintln!("measure: http_get loopback ms={}", t0.elapsed().as_millis());

    // The cap cuts the response.
    let (port, h) = serve_once(RESPONSE);
    let got = http::http_get(
        LOOPBACK,
        port,
        "/",
        Duration::from_millis(400),
        Duration::from_secs(2),
        15,
    )
    .unwrap();
    h.join().unwrap();
    assert_eq!(got, &RESPONSE[..15]);

    // Nothing listening: an error, not a hang.
    let t1 = Instant::now();
    let e = http::http_get(
        LOOPBACK,
        closed_port(),
        "/",
        Duration::from_millis(400),
        Duration::from_secs(2),
        1024,
    );
    assert!(e.is_err());
    assert!(t1.elapsed() < Duration::from_secs(3));
}

#[test]
fn winhttp_get_from_loopback_listener() {
    require_net!();
    let (port, h) = serve_once(RESPONSE);
    let t0 = Instant::now();
    let got = http::winhttp_get(
        LOOPBACK,
        port,
        "/x",
        false,
        Duration::from_millis(400),
        Duration::from_secs(2),
        64 * 1024,
    )
    .unwrap();
    let req = String::from_utf8_lossy(&h.join().unwrap()).into_owned();
    let text = String::from_utf8_lossy(&got).into_owned();
    eprintln!(
        "measure: winhttp plain loopback ms={}",
        t0.elapsed().as_millis()
    );
    assert!(text.starts_with("HTTP/1.0 200 OK\r\n"), "{text}");
    assert!(
        text.contains("\r\n\r\n<html><title>Loopback</title></html>"),
        "{text}"
    );
    assert!(req.starts_with("GET /x HTTP/1.1\r\n"), "{req}");
    assert!(req.contains("User-Agent: LanRing/"), "{req}");
    assert!(req.contains("Accept: text/html"), "{req}");
    assert!(!req.to_ascii_lowercase().contains("authorization"), "{req}");
    assert!(!req.to_ascii_lowercase().contains("cookie"), "{req}");

    // TLS against a plain listener fails (handshake), and quickly.
    let (port, h) = serve_once(RESPONSE);
    let t1 = Instant::now();
    let e = http::https_get(
        LOOPBACK,
        port,
        "/",
        Duration::from_millis(400),
        Duration::from_secs(2),
        1024,
    );
    let _ = h.join();
    eprintln!(
        "measure: https_get vs plain listener err={:?} ms={}",
        e.as_ref().err().and_then(|e| e.raw_os_error()),
        t1.elapsed().as_millis()
    );
    assert!(e.is_err());
    assert!(t1.elapsed() < Duration::from_secs(4));
}

#[test]
fn wol_to_loopback_broadcast() {
    require_net!();
    if level() != Some(true) {
        skip("set LANRING_NET_TESTS=lan");
        return;
    }
    let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let mut payload = vec![0xFF; 6];
    for _ in 0..16 {
        payload.extend_from_slice(&mac);
    }
    assert_eq!(payload.len(), 102);
    let t0 = Instant::now();
    let r = wol::send_broadcast(
        &payload,
        Ipv4Addr::new(127, 255, 255, 255),
        wol::WOL_PORT,
        3,
        100,
    );
    eprintln!(
        "measure: wol 127.255.255.255 ok={} err={:?} ms={}",
        r.is_ok(),
        r.as_ref().err().and_then(|e| e.raw_os_error()),
        t0.elapsed().as_millis()
    );
    r.unwrap();
}
