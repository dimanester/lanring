//! `WinBackend` on the Windows host (opt-in `LANRING_NET_TESTS=1`).
//! Traffic: loopback and this PC's own IP only (no multicast, no DNS
//! server, nothing else on the LAN).

#![cfg(windows)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lanring_engine::backend::{EchoStatus, TcpState};
use lanring_engine::{Backend, Cmd, Reply, ScanJob, ScanOptions, ScanRequest, Target, WinBackend};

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

fn enabled() -> bool {
    std::env::var("LANRING_NET_TESTS").is_ok_and(|v| !v.is_empty() && v != "0")
}

fn best() -> lanring_win::adapters::Adapter {
    let a = lanring_win::adapters::adapters().expect("adapters");
    let i = *lanring_win::adapters::rank(&a).first().expect("an adapter");
    a[i].clone()
}

/// Waits for the first reply `pick` accepts (others are skipped).
fn wait_for<T>(b: &WinBackend, secs: u64, mut pick: impl FnMut(Reply) -> Option<T>) -> Option<T> {
    let end = b.now_us() + secs * 1_000_000;
    while b.now_us() < end {
        if let Some(r) = b.next(end)
            && let Some(t) = pick(r)
        {
            return Some(t);
        }
    }
    None
}

#[test]
fn lifecycle_icmp_tcp_neighbors() {
    if !enabled() {
        skip("set LANRING_NET_TESTS=1");
        return;
    }
    let ad = best();
    let own = ad.ipv4.first().expect("IPv4").0;
    let b = WinBackend::new();
    b.submit(Cmd::Begin {
        if_index: ad.if_index,
        source: None,
        multicast_if: Some(own),
    });
    // ICMP to loopback and to the own IP.
    b.submit(Cmd::Ping {
        ip: Ipv4Addr::LOCALHOST,
        timeout_ms: 1000,
        token: 11,
    });
    b.submit(Cmd::Ping {
        ip: own,
        timeout_ms: 1000,
        token: 12,
    });
    let mut ok = Vec::new();
    while ok.len() < 2 {
        let e = wait_for(&b, 3, |r| match r {
            Reply::Echo(e) => Some(e),
            _ => None,
        })
        .expect("echo replies");
        assert_eq!(e.status, EchoStatus::Ok, "{e:?}");
        ok.push(e.token);
    }
    ok.sort_unstable();
    assert_eq!(ok, vec![11, 12]);
    // A closed loopback port: RST at once thanks to the RTO ioctl.
    let t0 = Instant::now();
    b.submit(Cmd::Tcp {
        ip: Ipv4Addr::LOCALHOST,
        port: 1,
        timeout_ms: 400,
        token: 21,
    });
    let t = wait_for(&b, 3, |r| match r {
        Reply::Tcp(t) => Some(t),
        _ => None,
    })
    .expect("tcp reply");
    assert_eq!((t.token, t.state), (21, TcpState::Closed));
    assert!(t0.elapsed() < Duration::from_millis(300));
    // The neighbor table of the adapter.
    b.submit(Cmd::Neighbors {
        if_index: ad.if_index,
    });
    let rows = wait_for(&b, 2, |r| match r {
        Reply::Neighbors { if_index, rows } if if_index == ad.if_index => Some(rows),
        _ => None,
    })
    .expect("neighbor reply")
    .expect("rows");
    assert!(rows.iter().all(|r| r.if_index == ad.if_index));
    let s = b.stats();
    assert_eq!(s.neighbor_calls, 1);
    assert_eq!(s.dropped_replies, 0);
    let t0 = Instant::now();
    drop(b);
    assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
}

/// HTTP through the pool against a loopback test listener; a cancelled
/// request reports nothing.
#[test]
fn http_pool_and_cancel() {
    if !enabled() {
        skip("set LANRING_NET_TESTS=1");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener"); // net-rules: allow (test)
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        for (n, conn) in listener.incoming().take(2).enumerate() {
            let Ok(mut c) = conn else { continue };
            let mut buf = [0u8; 1024];
            let _ = c.read(&mut buf);
            if n == 1 {
                // The second request is cancelled while we wait.
                std::thread::sleep(Duration::from_millis(600));
            }
            let _ = c.write_all(
                b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n<title>LanRing test</title>",
            );
        }
    });
    let b = WinBackend::new();
    let req = |token| Cmd::Http {
        ip: Ipv4Addr::LOCALHOST,
        port,
        tls: false,
        path: "/".into(),
        connect_ms: 400,
        total_ms: 2000,
        cap: 64 * 1024,
        token,
    };
    b.submit(req(31));
    let h = wait_for(&b, 3, |r| match r {
        Reply::Http(h) => Some(h),
        _ => None,
    })
    .expect("http reply");
    assert_eq!(h.token, 31);
    let body = h.result.expect("response");
    assert!(String::from_utf8_lossy(&body).contains("LanRing test"));
    b.submit(req(32));
    std::thread::sleep(Duration::from_millis(100));
    b.submit(Cmd::CancelAll);
    let late = wait_for(&b, 1, |r| match r {
        Reply::Http(h) => Some(h),
        _ => None,
    });
    assert!(late.is_none(), "{late:?}");
    let _ = server.join();
    drop(b);
}

/// A full scan job over the real backend: the own IP as a one-address
/// range, no name lookups (no multicast, no DNS), then a cancelled one.
#[test]
fn scan_job_own_ip_and_cancel() {
    if !enabled() {
        skip("set LANRING_NET_TESTS=1");
        return;
    }
    let own = best().ipv4.first().expect("IPv4").0;
    let b: Arc<dyn Backend> = Arc::new(WinBackend::new());
    let opts = ScanOptions {
        names: false,
        dns: false,
        ports: vec![135, 445],
        ..ScanOptions::default()
    };
    let req = ScanRequest {
        target: Target::Range(lanring_core::addr::RangeSpec::single(own)),
        adapter: None,
        opts: opts.clone(),
        known: None,
    };
    let s = ScanJob::start(b.clone(), req.clone(), Arc::new(|| {}))
        .expect("starts")
        .wait();
    assert!(!s.cancelled);
    assert_eq!(s.hosts.len(), 1);
    assert!(s.hosts[0].is_self);
    assert_eq!(s.per_source.guard_blocked, 0);
    let job = ScanJob::start(b.clone(), req, Arc::new(|| {})).expect("starts");
    std::thread::sleep(Duration::from_millis(100));
    let t0 = Instant::now();
    job.cancel();
    let s = job.wait();
    assert!(s.cancelled);
    assert!(t0.elapsed() < Duration::from_millis(500));
}
