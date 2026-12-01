//! Measurement tool for the adapters, neighbor-table and ICMP primitives
//! (SPEC.md §7, items 1, 2, 8, 9, 10). Plain `key=value` output on stdout.
//!
//! ```text
//! cargo run --target x86_64-pc-windows-gnu -p lanring-win --example probe_bench -- <command>
//!
//!   adapters                       list adapters (ranked order first)
//!   neighbors [if_index]           dump the IPv4 neighbor table
//!   ping <ip>... [--timeout ms] [--src ip] [--repeat k] [--gap ms]
//!                                  one echo per address (k rounds, gap ms
//!                                  apart), prints status, RTT and the time
//!                                  until the reply arrived
//!   icmp-cap <n> [--timeout ms]    n echoes at once to 127.0.0.1, 127.0.0.2, ...
//!                                  (loopback only): accepted / errors / time
//!   neighbor-cost [rounds]         time GetIpNetTable2 (default 200 calls)
//!   sendarp <ip> [--src ip]        time one SendARP
//!   watch-neighbor <ip> <seconds> [--ping]
//!                                  poll the entry every 100 ms, print state
//!                                  changes with timestamps; --ping sends one
//!                                  echo at t=0
//!   resolve <if_index> [--max n] [--secs s] [--swap]
//!                                  item 8: the Stale hosts of the
//!                                  interface's own /24 (at most n, default
//!                                  16) each get one echo; every other one
//!                                  also gets ResolveIpNetEntry2 right after
//!                                  it (--swap flips the halves). Prints
//!                                  when each entry turns Reachable (50 ms
//!                                  polls, at most s seconds, default 8)
//! ```
//!
//! Network safety: this tool sends only what the command line names; it
//! never sweeps. `icmp-cap` only targets 127.0.0.0/8. `resolve` picks its
//! targets from the neighbor table (hosts already cached as Stale on the
//! interface's own /24, never this PC) and sends one echo and at most one
//! resolution each. Commands that take a non-loopback address (`ping`,
//! `sendarp`, `watch-neighbor`, `resolve`) require the local dev exclude
//! list `LANRING_EXCLUDE` (hosts that must never receive anything; see
//! `tests/common/dev_exclude.rs`) and refuse every address on it.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use lanring_win::adapters::{self, Adapter};
use lanring_win::icmp::{EchoReply, EchoStatus, Pinger};
use lanring_win::neighbors::{self, Neighbor, NeighborState};

#[path = "../tests/common/dev_exclude.rs"]
mod dev_exclude;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!(
            "usage: probe_bench <adapters|neighbors|ping|icmp-cap|neighbor-cost|sendarp|watch-neighbor|resolve> ..."
        );
        return ExitCode::from(2);
    };
    let res = match cmd.as_str() {
        "adapters" => cmd_adapters(),
        "neighbors" => cmd_neighbors(rest),
        "ping" => cmd_ping(rest),
        "icmp-cap" => cmd_icmp_cap(rest),
        "neighbor-cost" => cmd_neighbor_cost(rest),
        "sendarp" => cmd_sendarp(rest),
        "watch-neighbor" => cmd_watch(rest),
        "resolve" => cmd_resolve(rest),
        other => Err(format!("unknown command {other}")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

type Res = Result<(), String>;

fn mac_str(m: Option<[u8; 6]>) -> String {
    match m {
        Some(m) => m
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
        None => "-".into(),
    }
}

fn parse_ip(s: &str) -> Result<Ipv4Addr, String> {
    s.parse().map_err(|_| format!("not an IPv4 address: {s}"))
}

/// Loopback passes; any other address needs `LANRING_EXCLUDE` and must
/// not be on it (see the module docs).
fn check_target(ip: Ipv4Addr) -> Result<Ipv4Addr, String> {
    if ip.is_loopback() {
        return Ok(ip);
    }
    if dev_exclude::required()?.contains(ip) {
        return Err(format!("refusing {ip}: listed in {}", dev_exclude::VAR));
    }
    Ok(ip)
}

/// Removes `--name value` from `args` and returns the value.
fn take_opt(args: &mut Vec<String>, name: &str) -> Option<String> {
    let i = args.iter().position(|a| a == name)?;
    if i + 1 >= args.len() {
        args.remove(i);
        return None;
    }
    let v = args.remove(i + 1);
    args.remove(i);
    Some(v)
}

/// Removes `--flag` from `args`; true if it was there.
fn take_flag(args: &mut Vec<String>, name: &str) -> bool {
    match args.iter().position(|a| a == name) {
        Some(i) => {
            args.remove(i);
            true
        }
        None => false,
    }
}

fn print_adapter(rank: Option<usize>, a: &Adapter) {
    let ipv4: Vec<String> = a.ipv4.iter().map(|(ip, p)| format!("{ip}/{p}")).collect();
    let gw: Vec<String> = a.gateways.iter().map(|g| g.to_string()).collect();
    let dns: Vec<String> = a.dns.iter().map(|g| g.to_string()).collect();
    println!(
        "adapter rank={} if_index={} luid={:#x} name={:?} desc={:?} mac={} up={} if_type={} medium={:?} tunnel={} hw={} connector={} bcast={} metric={} mtu={} speed={} ipv4=[{}] gw=[{}] dns=[{}] suffix={:?} dhcp={} vm_switch={}",
        rank.map_or("-".into(), |r| r.to_string()),
        a.if_index,
        a.luid,
        a.friendly_name,
        a.description,
        mac_str(a.mac),
        a.oper_up,
        a.if_type,
        a.medium,
        a.tunnel,
        a.hardware,
        a.connector_present,
        a.broadcast_access,
        a.metric,
        a.mtu,
        a.link_speed_bps,
        ipv4.join(","),
        gw.join(","),
        dns.join(","),
        a.dns_suffix,
        a.dhcp_server.map_or("-".into(), |d| d.to_string()),
        a.is_vm_switch(),
    );
}

fn cmd_adapters() -> Res {
    let t = Instant::now();
    let list = adapters::adapters().map_err(|e| e.to_string())?;
    let took = t.elapsed();
    let order = adapters::rank(&list);
    for (r, &i) in order.iter().enumerate() {
        if let Some(a) = list.get(i) {
            print_adapter(Some(r), a);
        }
    }
    for (i, a) in list.iter().enumerate() {
        if !order.contains(&i) {
            print_adapter(None, a);
        }
    }
    println!(
        "adapters count={} usable={} took_us={} computer_name={:?}",
        list.len(),
        order.len(),
        took.as_micros(),
        adapters::computer_name()
    );
    Ok(())
}

fn print_neighbor(n: &Neighbor) {
    println!(
        "neighbor if={} ip={} mac={} state={} router={} unreachable={}",
        n.if_index,
        n.ip,
        mac_str(n.mac),
        n.state.name(),
        n.is_router,
        n.is_unreachable
    );
}

fn cmd_neighbors(rest: &[String]) -> Res {
    let ix = match rest.first() {
        Some(s) => Some(s.parse::<u32>().map_err(|e| e.to_string())?),
        None => None,
    };
    let list = neighbors::neighbors(ix).map_err(|e| e.to_string())?;
    let mut states: BTreeMap<&str, usize> = BTreeMap::new();
    for n in &list {
        print_neighbor(n);
        *states.entry(n.state.name()).or_default() += 1;
    }
    let with_mac = list.iter().filter(|n| n.mac.is_some()).count();
    println!(
        "neighbors count={} with_mac={} states={states:?}",
        list.len(),
        with_mac
    );
    Ok(())
}

fn status_str(s: EchoStatus) -> String {
    match s {
        EchoStatus::Other(c) => format!("Other({c})"),
        s => format!("{s:?}"),
    }
}

fn cmd_ping(rest: &[String]) -> Res {
    let mut args = rest.to_vec();
    let timeout: u32 = take_opt(&mut args, "--timeout")
        .map(|s| s.parse().map_err(|_| "bad --timeout".to_string()))
        .transpose()?
        .unwrap_or(1000);
    let src = take_opt(&mut args, "--src")
        .map(|s| parse_ip(&s))
        .transpose()?;
    let repeat: usize = take_opt(&mut args, "--repeat")
        .map(|s| s.parse().map_err(|_| "bad --repeat".to_string()))
        .transpose()?
        .unwrap_or(1)
        .clamp(1, 100);
    let gap_ms: u64 = take_opt(&mut args, "--gap")
        .map(|s| s.parse().map_err(|_| "bad --gap".to_string()))
        .transpose()?
        .unwrap_or(1000);
    let ips = args
        .iter()
        .map(|s| parse_ip(s).and_then(check_target))
        .collect::<Result<Vec<_>, _>>()?;
    if ips.is_empty() {
        return Err("ping: no address".into());
    }
    let (tx, rx) = mpsc::channel::<EchoReply>();
    let pinger = Pinger::new(src, 64, tx).map_err(|e| e.to_string())?;
    for round in 0..repeat {
        if round > 0 {
            std::thread::sleep(Duration::from_millis(gap_ms));
        }
        let t0 = Instant::now();
        for (i, ip) in ips.iter().enumerate() {
            pinger.ping(*ip, timeout, i as u64);
        }
        for _ in 0..ips.len() {
            let r = rx
                .recv_timeout(Duration::from_millis(u64::from(timeout) + 5000))
                .map_err(|e| format!("no reply: {e}"))?;
            println!(
                "echo round={round} ip={} token={} status={} rtt_ms={} ttl={} timeout_ms={timeout} after_ms={:.1}",
                r.ip,
                r.token,
                status_str(r.status),
                r.rtt_ms,
                r.ttl,
                t0.elapsed().as_secs_f64() * 1000.0
            );
        }
    }
    let left = pinger.outstanding();
    let close = Instant::now();
    pinger.close();
    println!(
        "ping done outstanding_left={left} close_ms={:.1}",
        close.elapsed().as_secs_f64() * 1000.0
    );
    Ok(())
}

fn cmd_icmp_cap(rest: &[String]) -> Res {
    let mut args = rest.to_vec();
    let timeout: u32 = take_opt(&mut args, "--timeout")
        .map(|s| s.parse().map_err(|_| "bad --timeout".to_string()))
        .transpose()?
        .unwrap_or(1000);
    let n: usize = args
        .first()
        .ok_or("icmp-cap: missing n")?
        .parse()
        .map_err(|_| "icmp-cap: bad n")?;
    if n == 0 || n > 4096 {
        return Err("icmp-cap: n must be 1..=4096".into());
    }
    let (tx, rx) = mpsc::channel::<EchoReply>();
    let pinger = Pinger::new(None, n, tx).map_err(|e| e.to_string())?;
    let t0 = Instant::now();
    for i in 0..n {
        // 127.0.0.1, 127.0.0.2, ... (loopback only; skips .0 and .255).
        let k = i as u32;
        let ip = Ipv4Addr::new(127, 0, (k / 254) as u8, (k % 254 + 1) as u8);
        pinger.ping(ip, timeout, i as u64);
    }
    let mut by_status: BTreeMap<String, usize> = BTreeMap::new();
    let mut first_err: Option<String> = None;
    let mut max_rtt = 0;
    let mut last_ms = 0.0;
    for _ in 0..n {
        let Ok(r) = rx.recv_timeout(Duration::from_millis(u64::from(timeout) + 5000)) else {
            break;
        };
        let s = status_str(r.status);
        if !r.status.is_ok() && first_err.is_none() {
            first_err = Some(format!("{s} at token {}", r.token));
        }
        max_rtt = max_rtt.max(r.rtt_ms);
        last_ms = t0.elapsed().as_secs_f64() * 1000.0;
        *by_status.entry(s).or_default() += 1;
    }
    let received: usize = by_status.values().sum();
    let left = pinger.outstanding();
    pinger.close();
    println!(
        "icmp-cap n={n} received={received} by_status={by_status:?} first_error={} max_rtt_ms={max_rtt} all_in_ms={last_ms:.1} outstanding_left={left}",
        first_err.as_deref().unwrap_or("-")
    );
    Ok(())
}

fn cmd_neighbor_cost(rest: &[String]) -> Res {
    let rounds: usize = rest
        .first()
        .map(|s| s.parse().map_err(|_| "bad rounds"))
        .transpose()?
        .unwrap_or(200);
    let mut times = Vec::with_capacity(rounds);
    let mut rows = 0;
    for _ in 0..rounds {
        let t = Instant::now();
        let list = neighbors::neighbors(None).map_err(|e| e.to_string())?;
        times.push(t.elapsed().as_secs_f64() * 1e6);
        rows = list.len();
    }
    times.sort_by(f64::total_cmp);
    let avg = times.iter().sum::<f64>() / times.len().max(1) as f64;
    let pct = |p: f64| {
        times
            .get(((times.len() as f64 - 1.0) * p).round() as usize)
            .copied()
            .unwrap_or(0.0)
    };
    println!(
        "neighbor-cost rounds={rounds} rows={rows} avg_us={avg:.0} min_us={:.0} p50_us={:.0} p95_us={:.0} max_us={:.0}",
        pct(0.0),
        pct(0.5),
        pct(0.95),
        pct(1.0)
    );
    Ok(())
}

fn cmd_sendarp(rest: &[String]) -> Res {
    let mut args = rest.to_vec();
    let src = take_opt(&mut args, "--src")
        .map(|s| parse_ip(&s))
        .transpose()?
        .unwrap_or(Ipv4Addr::UNSPECIFIED);
    let ip = check_target(parse_ip(args.first().ok_or("sendarp: missing ip")?)?)?;
    let t = Instant::now();
    let res = neighbors::send_arp(src, ip);
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    match res {
        Ok(mac) => println!("sendarp ip={ip} ok mac={} ms={ms:.1}", mac_str(Some(mac))),
        Err(e) => println!(
            "sendarp ip={ip} error={} code={:?} ms={ms:.1}",
            e,
            e.raw_os_error()
        ),
    }
    Ok(())
}

fn cmd_watch(rest: &[String]) -> Res {
    let mut args = rest.to_vec();
    let ping = take_flag(&mut args, "--ping");
    let ip = check_target(parse_ip(args.first().ok_or("watch-neighbor: missing ip")?)?)?;
    let secs: f64 = args
        .get(1)
        .ok_or("watch-neighbor: missing seconds")?
        .parse()
        .map_err(|_| "bad seconds")?;
    let (tx, rx) = mpsc::channel::<EchoReply>();
    let pinger = if ping {
        Some(Pinger::new(None, 4, tx).map_err(|e| e.to_string())?)
    } else {
        None
    };
    let t0 = Instant::now();
    let mut last: Option<String> = None;
    let mut report = |what: String| {
        if last.as_deref() != Some(&what) {
            println!("t_ms={:.0} {what}", t0.elapsed().as_secs_f64() * 1000.0);
            last = Some(what);
        }
    };
    let entry = || -> Result<String, String> {
        let list = neighbors::neighbors(None).map_err(|e| e.to_string())?;
        Ok(match list.iter().find(|n| n.ip == ip) {
            Some(n) => format!(
                "state={} mac={} unreachable={}",
                n.state.name(),
                mac_str(n.mac),
                n.is_unreachable
            ),
            None => "state=absent".into(),
        })
    };
    report(entry()?);
    if let Some(p) = &pinger {
        p.ping(ip, 1000, 0);
    }
    while t0.elapsed().as_secs_f64() < secs {
        std::thread::sleep(Duration::from_millis(100));
        if let Ok(r) = rx.try_recv() {
            println!(
                "t_ms={:.0} echo status={} rtt_ms={}",
                t0.elapsed().as_secs_f64() * 1000.0,
                status_str(r.status),
                r.rtt_ms
            );
        }
        report(entry()?);
    }
    if let Some(p) = pinger {
        p.close();
    }
    Ok(())
}

fn cmd_resolve(rest: &[String]) -> Res {
    let mut args = rest.to_vec();
    let max: usize = take_opt(&mut args, "--max")
        .map(|s| s.parse().map_err(|_| "bad --max".to_string()))
        .transpose()?
        .unwrap_or(16)
        .clamp(1, 64);
    let secs: f64 = take_opt(&mut args, "--secs")
        .map(|s| s.parse::<f64>().map_err(|_| "bad --secs".to_string()))
        .transpose()?
        .unwrap_or(8.0)
        .clamp(1.0, 30.0);
    let swap = take_flag(&mut args, "--swap");
    let if_index: u32 = args
        .first()
        .ok_or("resolve: missing if_index")?
        .parse()
        .map_err(|_| "resolve: bad if_index")?;
    let list = adapters::adapters().map_err(|e| e.to_string())?;
    let own = list
        .iter()
        .find(|a| a.if_index == if_index)
        .and_then(|a| a.ipv4.first())
        .map(|(ip, _)| *ip)
        .ok_or("resolve: no IPv4 address on that interface")?;
    let net = own.octets();
    // Targets: Stale entries with a MAC in the own /24, never this PC, never
    // .0 / .255 and never an address on LANRING_EXCLUDE (required here).
    let exclude = dev_exclude::required()?;
    let mut targets: Vec<Ipv4Addr> = neighbors::neighbors(Some(if_index))
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|n| n.mac.is_some() && n.state == NeighborState::Stale)
        .map(|n| n.ip)
        .filter(|ip| {
            let o = ip.octets();
            o[..3] == net[..3] && *ip != own && o[3] != 0 && o[3] != 255
        })
        .filter(|ip| !exclude.contains(*ip))
        .collect();
    targets.sort();
    targets.truncate(max);
    if targets.is_empty() {
        println!("resolve targets=0 (no Stale entries on the own /24)");
        return Ok(());
    }
    let with_resolve = |i: usize| (i % 2 == 1) != swap;
    let (tx, rx) = mpsc::channel::<EchoReply>();
    let pinger = Pinger::new(Some(own), targets.len(), tx).map_err(|e| e.to_string())?;
    let (rtx, rrx) = mpsc::channel::<(Ipv4Addr, f64, f64, String)>();
    let to_resolve: Vec<Ipv4Addr> = targets
        .iter()
        .enumerate()
        .filter(|(i, _)| with_resolve(*i))
        .map(|(_, ip)| *ip)
        .collect();
    let t0 = Instant::now();
    for (i, ip) in targets.iter().enumerate() {
        pinger.ping(*ip, 1000, i as u64);
    }
    // ResolveIpNetEntry2 blocks, so the calls run one after another on a
    // thread of their own while the main thread polls the table.
    let worker = std::thread::spawn(move || {
        for ip in to_resolve {
            let start = t0.elapsed().as_secs_f64() * 1000.0;
            let t = Instant::now();
            let res = neighbors::resolve_entry(if_index, ip);
            let ms = t.elapsed().as_secs_f64() * 1000.0;
            let what = match res {
                Ok(n) => format!("ok state={} mac={}", n.state.name(), mac_str(n.mac)),
                Err(e) => format!("error={e} code={:?}", e.raw_os_error()),
            };
            if rtx.send((ip, start, ms, what)).is_err() {
                return;
            }
        }
    });
    let mut reachable: BTreeMap<Ipv4Addr, f64> = BTreeMap::new();
    let mut last: BTreeMap<Ipv4Addr, &'static str> = BTreeMap::new();
    while t0.elapsed().as_secs_f64() < secs && reachable.len() < targets.len() {
        let now = t0.elapsed().as_secs_f64() * 1000.0;
        let snap = neighbors::neighbors(Some(if_index)).map_err(|e| e.to_string())?;
        for ip in &targets {
            let st = snap
                .iter()
                .find(|n| n.ip == *ip)
                .map_or("absent", |n| n.state.name());
            if last.get(ip) != Some(&st) {
                println!("t_ms={now:.0} ip={ip} state={st}");
                last.insert(*ip, st);
            }
            if st == "Reachable" {
                reachable.entry(*ip).or_insert(now);
            }
        }
        while let Ok(r) = rx.try_recv() {
            println!(
                "t_ms={now:.0} ip={} echo={} rtt_ms={}",
                r.ip,
                status_str(r.status),
                r.rtt_ms
            );
        }
        while let Ok((ip, start, ms, what)) = rrx.try_recv() {
            println!("t_ms={now:.0} ip={ip} resolve start_ms={start:.0} call_ms={ms:.1} {what}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = worker.join();
    while let Ok((ip, start, ms, what)) = rrx.try_recv() {
        println!("late ip={ip} resolve start_ms={start:.0} call_ms={ms:.1} {what}");
    }
    pinger.close();
    for (i, ip) in targets.iter().enumerate() {
        println!(
            "result ip={ip} group={} reachable_ms={}",
            if with_resolve(i) { "resolve" } else { "echo" },
            reachable
                .get(ip)
                .map_or("never".to_string(), |t| format!("{t:.0}"))
        );
    }
    println!(
        "resolve targets={} reachable={} secs={secs}",
        targets.len(),
        reachable.len()
    );
    Ok(())
}
