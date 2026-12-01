//! Measurement tool for the socket primitives (SPEC.md §7, items 3–5).
//! Plain `key=value` output on stdout; never prints addresses or names
//! of other devices (counts and timings only).
//!
//! ```text
//! cargo run --target x86_64-pc-windows-gnu -p lanring-win --example net_probe -- <step>
//!
//!   rto              closed-port RST latency on 127.0.0.1 and the own IP:
//!                    SIO_TCP_INITIAL_RTO (Rtt 0 / unspecified), none, and
//!                    TCP_MAXRTMS as the fallback
//!   udp-unbound      unbound UDP socket + sendto (own IP, closed port)
//!   udp-bind-any     explicit bind 0.0.0.0:0 + sendto
//!   udp-bind-own     explicit bind <own IP>:0 + sendto
//!   tcp-probe        TcpProber connect to a closed port on the own IP
//!   listen-loopback  a TCP listener on 127.0.0.1:0 (nothing connects)
//!   winhttp          WinHTTP GET to a loopback listener
//!   https-silent     https_get to a loopback listener that accepts and
//!                    never answers: how well the overall deadline holds
//!   https-titles T   HTTPS title fetches (GET / only) to the targets
//!                    `T` = `ip:port[,ip:port…]` (private IPv4 only;
//!                    requires `LANRING_EXCLUDE` and refuses every address
//!                    on it): once with WinHTTP's default TLS versions and
//!                    no retries (the M2 behavior), once as `https_get`
//!                    does it now; prints each attempt's error and
//!                    secure-failure flags, never the addresses (targets
//!                    are numbered)
//!   mcast            ONE SSDP M-SEARCH (ssdp:all, MX 1) and ONE mDNS
//!                    _services._dns-sd._udp.local PTR query (QU) from
//!                    unbound sockets with IP_MULTICAST_IF; counts the
//!                    unicast replies arriving within 3 s
//! ```
//!
//! Every step except `rto` and `mcast` holds the process for 4 s after
//! its action, so a firewall dialog has time to appear while it runs.
//!
//! Network safety: unicast only to 127.0.0.1 and the PC's own IPv4; the
//! two multicast queries go to their link-local groups once. The explicit
//! binds use port 0 (ephemeral) and exist only to measure the firewall's
//! reaction; LanRing itself never binds. `https-titles` is the only step
//! that reaches other hosts, and only the ones named on its command line.
//!
//! The local dev exclude list `LANRING_EXCLUDE` (see
//! `tests/common/dev_exclude.rs`; never committed) is honored throughout:
//! a listed own address is refused, and `https-titles` does not run
//! without the list.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket};
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use lanring_win::tcp::{RtoMode, TcpProber};
use lanring_win::udp::{UdpEndpoint, UdpKind};
use lanring_win::{adapters, http, wsa};

#[path = "../tests/common/dev_exclude.rs"]
mod dev_exclude;

const HOLD: Duration = Duration::from_secs(4);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(step) = args.first() else {
        eprintln!(
            "usage: net_probe <rto|udp-unbound|udp-bind-any|udp-bind-own|tcp-probe|listen-loopback|winhttp|https-silent|https-titles T|mcast>"
        );
        return ExitCode::from(2);
    };
    let res = match step.as_str() {
        "rto" => step_rto(),
        "udp-unbound" => step_udp(Bind::None),
        "udp-bind-any" => step_udp(Bind::Any),
        "udp-bind-own" => step_udp(Bind::Own),
        "tcp-probe" => step_tcp_probe(),
        "listen-loopback" => step_listen(),
        "winhttp" => step_winhttp(),
        "https-silent" => step_https_silent(),
        "https-titles" => step_https_titles(args.get(1).map(String::as_str).unwrap_or("")),
        "mcast" => step_mcast(),
        other => Err(format!("unknown step {other}")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The best-ranked adapter's first IPv4 address.
fn own_ip() -> Result<Ipv4Addr, String> {
    let list = adapters::adapters().map_err(|e| format!("adapters: {e}"))?;
    let best = adapters::rank(&list)
        .into_iter()
        .next()
        .ok_or("no usable adapter")?;
    let ip = list
        .get(best)
        .and_then(|a| a.ipv4.first())
        .map(|x| x.0)
        .ok_or("adapter without IPv4")?;
    if dev_exclude::optional()?.contains(ip) {
        return Err(format!(
            "refusing the own address: listed in {}",
            dev_exclude::VAR
        ));
    }
    Ok(ip)
}

/// A loopback TCP port with nothing listening (a dropped listener's).
fn closed_port() -> Result<u16, String> {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?; // net-rules: allow (measurement)
    let port = l.local_addr().map_err(|e| e.to_string())?.port();
    drop(l);
    Ok(port)
}

fn median(mut v: Vec<f32>) -> f32 {
    v.sort_by(|a, b| a.total_cmp(b));
    v.get(v.len() / 2).copied().unwrap_or(f32::NAN)
}

/// Median closed-port latency of `reps` probes with the given setup.
fn rst_latency(
    target: Ipv4Addr,
    port: u16,
    mode: RtoMode,
    reps: u32,
) -> Result<(f32, Option<bool>, String), String> {
    let (tx, rx) = mpsc::channel();
    let p = TcpProber::with_rto(4, mode, tx).map_err(|e| e.to_string())?;
    let mut v = Vec::new();
    let mut states = Vec::new();
    for i in 0..reps {
        p.probe(target, port, 6000, u64::from(i));
        let r = rx
            .recv_timeout(Duration::from_secs(8))
            .map_err(|_| "no result".to_string())?;
        v.push(r.rtt_ms);
        states.push(format!("{:?}", r.state));
    }
    states.dedup();
    Ok((median(v), p.rto_ioctl_supported(), states.join("/")))
}

/// Closed-port latency with `TCP_MAXRTMS` set and no RTO ioctl (raw
/// sockets here, the prober has no such mode).
fn maxrtms_latency(target: Ipv4Addr, port: u16, ms: u32, reps: u32) -> Result<(f32, bool), String> {
    let mut v = Vec::new();
    let mut ok = true;
    for _ in 0..reps {
        let s = wsa::tcp_socket().map_err(|e| e.to_string())?;
        ok &= wsa::set_tcp_max_rt_ms(&s, ms).is_ok();
        wsa::set_nonblocking(&s, true).map_err(|e| e.to_string())?;
        wsa::set_linger_zero(&s).map_err(|e| e.to_string())?;
        let t0 = Instant::now();
        let _ = wsa::start_connect(&s, SocketAddrV4::new(target, port));
        loop {
            let mut w = wsa::FdSet::<4>::new();
            let mut e = wsa::FdSet::<4>::new();
            w.insert(&s);
            e.insert(&s);
            let n = wsa::select(None, Some(&mut w), Some(&mut e), Duration::from_millis(10))
                .map_err(|e| e.to_string())?;
            if n > 0 || t0.elapsed() > Duration::from_secs(6) {
                break;
            }
        }
        v.push(t0.elapsed().as_secs_f32() * 1000.0);
    }
    Ok((median(v), ok))
}

fn step_rto() -> Result<(), String> {
    let port = closed_port()?;
    let own = own_ip()?;
    for (label, target) in [("loopback", Ipv4Addr::LOCALHOST), ("own_ip", own)] {
        for (mode_label, mode) in [
            ("ioctl_rtt0", RtoMode::NoSynRetransmissions { rtt: 0 }),
            (
                "ioctl_rtt_unspecified",
                RtoMode::NoSynRetransmissions {
                    rtt: wsa::TCP_UNSPECIFIED_RTT,
                },
            ),
            ("no_ioctl", RtoMode::Off),
        ] {
            let (ms, supported, states) = rst_latency(target, port, mode, 3)?;
            println!(
                "rto target={label} mode={mode_label} supported={supported:?} states={states} median_ms={ms:.1}"
            );
        }
        let (ms, ok) = maxrtms_latency(target, port, 300, 3)?;
        println!("rto target={label} mode=maxrtms_300 setsockopt_ok={ok} median_ms={ms:.1}");
    }
    Ok(())
}

enum Bind {
    None,
    Any,
    Own,
}

fn step_udp(bind: Bind) -> Result<(), String> {
    let own = own_ip()?;
    let port = closed_port()?;
    let s: UdpSocket = match bind {
        Bind::None => wsa::udp_socket().map_err(|e| e.to_string())?,
        Bind::Any => UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|e| e.to_string())?, // net-rules: allow (measurement)
        Bind::Own => UdpSocket::bind((own, 0)).map_err(|e| e.to_string())?, // net-rules: allow (measurement)
    };
    s.send_to(b"lanring firewall probe", (own, port))
        .map_err(|e| e.to_string())?;
    let local_unspecified = s
        .local_addr()
        .map(|a| a.ip().is_unspecified())
        .unwrap_or(false);
    println!("udp sent=1 local_ip_unspecified={local_unspecified}");
    // Keep the socket open (and reading) while the firewall may react.
    s.set_read_timeout(Some(HOLD)).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 64];
    let got = s.recv_from(&mut buf).is_ok();
    println!("udp held_ms={} got_datagram={got}", HOLD.as_millis());
    Ok(())
}

fn step_tcp_probe() -> Result<(), String> {
    let own = own_ip()?;
    let port = closed_port()?;
    let (tx, rx) = mpsc::channel();
    let p = TcpProber::new(4, tx).map_err(|e| e.to_string())?;
    p.probe(own, port, 1000, 1);
    let r = rx
        .recv_timeout(Duration::from_secs(3))
        .map_err(|_| "no result")?;
    println!(
        "tcp own_ip closed state={:?} ms={:.2} rto_ioctl={:?}",
        r.state,
        r.rtt_ms,
        p.rto_ioctl_supported()
    );
    std::thread::sleep(HOLD);
    Ok(())
}

fn step_listen() -> Result<(), String> {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?; // net-rules: allow (measurement)
    println!("listen loopback ok=true");
    std::thread::sleep(HOLD);
    drop(l);
    Ok(())
}

fn step_winhttp() -> Result<(), String> {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?; // net-rules: allow (measurement)
    let port = l.local_addr().map_err(|e| e.to_string())?.port();
    let server = std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let _ =
                s.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n<title>t</title>");
        }
    });
    let t0 = Instant::now();
    let r = http::winhttp_get(
        Ipv4Addr::LOCALHOST,
        port,
        "/",
        false,
        Duration::from_millis(400),
        Duration::from_secs(2),
        4096,
    );
    let _ = server.join();
    println!(
        "winhttp loopback ok={} bytes={} ms={}",
        r.is_ok(),
        r.as_ref().map(|b| b.len()).unwrap_or(0),
        t0.elapsed().as_millis()
    );
    std::thread::sleep(HOLD);
    Ok(())
}

/// `https-titles`: see the module docs.
fn step_https_titles(list: &str) -> Result<(), String> {
    let exclude = dev_exclude::required()?;
    let mut targets = Vec::new();
    for t in list.split(',').filter(|t| !t.trim().is_empty()) {
        let a: SocketAddrV4 = t.trim().parse().map_err(|e| format!("{t}: {e}"))?;
        // Safety rails: the LAN only, and nothing on LANRING_EXCLUDE.
        if !a.ip().is_private() || exclude.contains(*a.ip()) {
            return Err(format!("target {} refused", targets.len()));
        }
        targets.push(a);
    }
    if targets.is_empty() {
        return Err("https-titles needs ip:port[,ip:port...]".into());
    }
    let modes = [
        ("m2-default", http::TlsAttempt::default(), false),
        (
            "m4",
            http::TlsAttempt {
                protocols: http::PROTOCOL_LADDER[0],
                ..http::TlsAttempt::default()
            },
            true,
        ),
    ];
    for (k, a) in targets.iter().enumerate() {
        for (mode, first, retry) in modes {
            let t0 = Instant::now();
            let (r, attempts) = http::https_get_measure(
                *a.ip(),
                a.port(),
                "/",
                Duration::from_millis(400),
                Duration::from_secs(4),
                64 * 1024,
                first,
                retry,
            );
            let (status, title) = match &r {
                Ok(b) => {
                    let head =
                        String::from_utf8_lossy(b.get(..b.len().min(16)).unwrap_or_default())
                            .to_string();
                    let status = head.split_whitespace().nth(1).unwrap_or("?").to_string();
                    let lower = b.to_ascii_lowercase();
                    let title = lower.windows(6).any(|w| w == b"<title");
                    (status, title)
                }
                Err(_) => ("-".to_string(), false),
            };
            let tries: Vec<String> = attempts
                .iter()
                .map(|t| {
                    format!(
                        "{{proto=0x{:x} http10={} nocert={} err={} flags=0x{:x} ms={}}}",
                        t.protocols,
                        t.http10,
                        t.no_client_cert,
                        t.error.map_or("none".to_string(), |e| e.to_string()),
                        t.secure_flags,
                        t.ms
                    )
                })
                .collect();
            println!(
                "https target={k} port={} mode={mode} ok={} status={status} title={title} err={:?} ms={} attempts=[{}]",
                a.port(),
                r.is_ok(),
                r.as_ref().err().map(|e| e.raw_os_error().unwrap_or(-1)),
                t0.elapsed().as_millis(),
                tries.join(" ")
            );
        }
    }
    Ok(())
}

fn step_https_silent() -> Result<(), String> {
    for total_ms in [4000u64, 2000, 1000, 500, 500, 1000] {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?; // net-rules: allow (measurement)
        let port = l.local_addr().map_err(|e| e.to_string())?.port();
        let hold = Duration::from_millis(total_ms * 3 + 2000);
        let server = std::thread::spawn(move || {
            if let Ok((s, _)) = l.accept() {
                std::thread::sleep(hold);
                drop(s);
            }
        });
        let t0 = Instant::now();
        let r = http::https_get(
            Ipv4Addr::LOCALHOST,
            port,
            "/",
            Duration::from_millis(400),
            Duration::from_millis(total_ms),
            4096,
        );
        println!(
            "https-silent total_ms={total_ms} elapsed_ms={} err={:?}",
            t0.elapsed().as_millis(),
            r.as_ref().err().and_then(|e| e.raw_os_error())
        );
        let _ = server.join();
    }
    Ok(())
}

/// `_services._dns-sd._udp.local` PTR, class IN with the QU bit.
fn mdns_services_query() -> Vec<u8> {
    let mut q = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["_services", "_dns-sd", "_udp", "local"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0x00, 0x0C, 0x80, 0x01]);
    q
}

const MSEARCH: &[u8] = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";

fn step_mcast() -> Result<(), String> {
    let own = own_ip()?;
    let (tx, rx) = mpsc::channel();
    let ep = UdpEndpoint::new(&[UdpKind::Ssdp, UdpKind::Mdns], Some(own), tx)
        .map_err(|e| e.to_string())?;
    let t0 = Instant::now();
    ep.send(
        UdpKind::Ssdp,
        SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900),
        MSEARCH,
    )
    .map_err(|e| format!("ssdp send: {e}"))?;
    ep.send(
        UdpKind::Mdns,
        SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353),
        &mdns_services_query(),
    )
    .map_err(|e| format!("mdns send: {e}"))?;
    let mut ssdp = Vec::new();
    let mut mdns = Vec::new();
    let end = t0 + Duration::from_secs(3);
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        let Ok(r) = rx.recv_timeout(left) else { break };
        let at = t0.elapsed().as_secs_f32() * 1000.0;
        let from_self = *r.from.ip() == own;
        match r.kind {
            UdpKind::Ssdp => ssdp.push((r.from, at, from_self)),
            UdpKind::Mdns => mdns.push((r.from, at, from_self)),
            _ => {}
        }
    }
    for (name, v) in [("ssdp", &ssdp), ("mdns", &mdns)] {
        let mut sources: Vec<Ipv4Addr> = v.iter().map(|x| *x.0.ip()).collect();
        sources.sort();
        sources.dedup();
        let times: Vec<f32> = v.iter().map(|x| x.1).collect();
        let first = times.iter().copied().fold(f32::INFINITY, f32::min);
        let last = times.iter().copied().fold(0.0f32, f32::max);
        println!(
            "mcast {name} replies={} sources={} from_self={} first_ms={:.0} median_ms={:.0} last_ms={:.0}",
            v.len(),
            sources.len(),
            v.iter().filter(|x| x.2).count(),
            if v.is_empty() { f32::NAN } else { first },
            median(times),
            if v.is_empty() { f32::NAN } else { last },
        );
    }
    println!("mcast dropped={}", ep.dropped());
    Ok(())
}
