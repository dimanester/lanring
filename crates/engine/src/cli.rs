//! The headless command line (SPEC.md §6): `lanring-cli [TARGET] [opts]`
//! and `lanring.exe --cli [TARGET] [opts]`.
//!
//! [`run_cli`] parses the arguments, creates a [`WinBackend`], installs
//! the Ctrl+C handler and runs [`run_cli_with`], which does the work over
//! any [`Backend`] (the tests drive it over the simulator). Parsing
//! follows RingScan's `cli.rs`: `--opt value` and `--opt=value`, a bare
//! `--cli` mode switch is ignored.
//!
//! Output goes to stdout: a table (default), `--json` (core
//! `export::to_json`, schema 1) or `--csv` (core `export::to_csv`).
//! `--progress` writes progress lines to stderr (default when stderr is a
//! terminal), `--trace` writes every event with its scan time to stderr.
//!
//! Exit codes: 0 completed; 1 could not run (no adapter, adapter not
//! found, ICMP unavailable, known.json unreadable, `--remember` could not
//! save it (the results are still printed), Wake-on-LAN send failed); 2
//! usage; 3 refused by a safety rule (public range, too many
//! hosts); 130 interrupted (partial results printed, `"cancelled": true`).

use std::collections::HashSet;
use std::io::{IsTerminal, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use lanring_core::addr::RangeSpec;
use lanring_core::export::{self, ExportHost, HostMeta, NetworkMeta, ScanMeta};
use lanring_core::host::{Host, HostState};
use lanring_core::known::{KnownNetwork, KnownStore};
use lanring_core::ports::{DEFAULT_PORTS, format_port_list, parse_port_list};
use lanring_core::{Ipv4Net, Mac, oui};
use lanring_win::adapters::rank;
use serde_json::json;

use crate::backend::{Adapter, Backend, Medium};
use crate::scan::{
    ExcludeList, HARD_MAX_HOSTS, Note, Phase, ScanEvent, ScanJob, ScanOptions, ScanRequest,
    ScanSummary, Target,
};
use crate::store::{self, KnownFile, LoadReport};
use crate::winnet::WinBackend;

/// The program version (`--version`, the JSON `tool`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Exit code: completed.
pub const EXIT_OK: i32 = 0;
/// Exit code: could not run.
pub const EXIT_FAILED: i32 = 1;
/// Exit code: usage error.
pub const EXIT_USAGE: i32 = 2;
/// Exit code: refused by a safety rule.
pub const EXIT_REFUSED: i32 = 3;
/// Exit code: interrupted by Ctrl+C.
pub const EXIT_INTERRUPTED: i32 = 130;

const USAGE: &str = "\
Usage: lanring-cli [TARGET] [options]
       lanring.exe --cli [TARGET] [options]

Scans the local network, or TARGET (a CIDR such as 192.168.77.0/24, a range
such as 192.168.77.10-50 or 192.168.77.10-192.168.77.60, or one address), and
prints the hosts found.

Output:
  --json                  one JSON object (schema 1)
  --csv                   CSV with a fixed header (default: a table)
  --all                   also list the addresses that did not answer
  --progress              progress lines on stderr (default: if a terminal)
  --no-progress           no progress lines
  --trace                 every scan event with its time on stderr

Network:
  --adapter <name|index>  scan on this adapter (see --list-adapters)

Probing:
  --ports <list|default|none>
                          TCP ports to probe (22,80,8000-8010; default:
                          the 20 default ports)
  --no-ports              no port probes (same as --ports none)
  --timeout <ms>          TCP connect timeout (default 400 on-link, 800
                          routed); ICMP waits max(ms, 1000)
  --sweep <ms>            when the alive set is published (default 2000)
  --no-names              no NBSTAT, mDNS, SSDP or DNS name lookups
  --no-dns                no DNS PTR lookups
  --allow-public-dns      PTR lookups also to non-private DNS servers
  --no-http               no page titles or UPnP device descriptions
  --exclude <list>        send nothing at all to these hosts: IPs, CIDRs,
                          ranges or MACs, comma separated (repeatable)
  --gentle                pace the ICMP sweep, fewer sockets at once

Safety:
  --allow-public          allow ranges that are not private
  --max-hosts <N>         refuse more addresses than N (default 4096,
                          at most 65536)

Known devices (known.json):
  --known                 add custom names, first / last seen, new (read-only)
  --remember              also record this scan

Other:
  --wake <MAC>            send a Wake-on-LAN packet and exit
  --broadcast <ip>        where --wake sends it (default: the broadcast
                          address of the adapter's network)
  --list-adapters         list the network adapters and exit (--json too)
  --version               print the version
  -h, --help              this help

Exit codes: 0 done, 1 could not run (or --remember could not save), 2 usage
error, 3 refused by a safety rule, 130 interrupted (partial results printed).
";

/// The output format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Format {
    /// A human-readable table.
    #[default]
    Table,
    /// `export::to_json`.
    Json,
    /// `export::to_csv`.
    Csv,
}

/// The options of a scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanArgs {
    /// The target as typed (`None` = auto).
    pub target: Option<RangeSpec>,
    /// `--adapter`.
    pub adapter: Option<String>,
    /// The output format.
    pub format: Format,
    /// `--all`.
    pub all: bool,
    /// `--progress` / `--no-progress`; `None` = when stderr is a terminal.
    pub progress: Option<bool>,
    /// `--trace`.
    pub trace: bool,
    /// `--known`.
    pub known: bool,
    /// `--remember`.
    pub remember: bool,
    /// The scan options.
    pub opts: ScanOptions,
}

/// What the command line asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// `-h`.
    Help,
    /// `--version`.
    Version,
    /// `--list-adapters` (`json` with `--json`).
    ListAdapters {
        /// JSON output.
        json: bool,
    },
    /// `--wake <MAC> [--broadcast <ip>]`.
    Wake {
        /// The device.
        mac: Mac,
        /// The broadcast address (`None` = the adapter's).
        broadcast: Option<Ipv4Addr>,
    },
    /// A scan.
    Scan(Box<ScanArgs>),
}

/// Parses the arguments after the program name (`--cli` may be among
/// them). `Err` is a usage error.
pub fn parse_args(args: &[String]) -> Result<Command, String> {
    let mut a = ScanArgs {
        target: None,
        adapter: None,
        format: Format::Table,
        all: false,
        progress: None,
        trace: false,
        known: false,
        remember: false,
        opts: ScanOptions::default(),
    };
    let mut help = false;
    let mut version = false;
    let mut list = false;
    let mut wake: Option<Mac> = None;
    let mut broadcast: Option<Ipv4Addr> = None;
    let mut csv = false;
    let mut json = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v.to_string())),
            _ => (arg.as_str(), None),
        };
        let mut value = |name: &str| -> Result<String, String> {
            match inline.clone() {
                Some(v) => Ok(v),
                None => it.next().cloned().ok_or(format!("{name} needs a value")),
            }
        };
        let flag = |name: &str| -> Result<(), String> {
            match &inline {
                Some(_) => Err(format!("{name} takes no value")),
                None => Ok(()),
            }
        };
        match key {
            "-h" | "--help" | "/?" => help = true,
            "--cli" => {
                if let Some(v) = inline.clone() {
                    set_target(&mut a, &v)?;
                }
            }
            "--version" | "-V" => version = true,
            "--json" => {
                flag(key)?;
                json = true;
            }
            "--csv" => {
                flag(key)?;
                csv = true;
            }
            "--all" => a.all = true,
            "--progress" => a.progress = Some(true),
            "--no-progress" => a.progress = Some(false),
            "--trace" => a.trace = true,
            "--adapter" => a.adapter = Some(value(key)?),
            "--ports" => {
                let v = value(key)?;
                a.opts.ports = match v.trim() {
                    "default" => DEFAULT_PORTS.to_vec(),
                    "none" | "" => Vec::new(),
                    list => parse_port_list(list).map_err(|e| format!("--ports: {e}"))?,
                };
            }
            "--no-ports" => a.opts.ports.clear(),
            "--timeout" => {
                let ms = number(key, &value(key)?, 50, 10_000)?;
                a.opts.tcp_timeout_ms = Some(ms);
                a.opts.icmp_timeout_ms = ms.max(1000);
            }
            "--sweep" => a.opts.sweep_ms = number(key, &value(key)?, 500, 10_000)?,
            "--no-names" => {
                a.opts.names = false;
                a.opts.dns = false;
            }
            "--no-dns" => a.opts.dns = false,
            "--allow-public-dns" => a.opts.allow_public_dns = true,
            "--no-http" => a.opts.http = false,
            "--exclude" => {
                let v = value(key)?;
                let l: ExcludeList = v.parse().map_err(|e| format!("--exclude: {e}"))?;
                a.opts.exclude.ranges.extend(l.ranges);
                a.opts.exclude.macs.extend(l.macs);
            }
            "--gentle" => a.opts.gentle = true,
            "--allow-public" => a.opts.allow_public = true,
            "--max-hosts" => a.opts.max_hosts = number(key, &value(key)?, 1, HARD_MAX_HOSTS)?,
            "--known" => a.known = true,
            "--remember" => {
                a.known = true;
                a.remember = true;
            }
            "--wake" => {
                let v = value(key)?;
                wake = Some(
                    v.trim()
                        .parse()
                        .map_err(|_| format!("--wake: not a MAC address: {}", shorten(&v)))?,
                );
            }
            "--broadcast" => {
                let v = value(key)?;
                broadcast =
                    Some(v.trim().parse().map_err(|_| {
                        format!("--broadcast: not an IPv4 address: {}", shorten(&v))
                    })?);
            }
            "--list-adapters" => list = true,
            k if k.starts_with('-') && k.len() > 1 => {
                return Err(format!("unknown option: {}", shorten(k)));
            }
            _ if a.target.is_none() => set_target(&mut a, arg)?,
            _ => return Err(format!("unexpected argument: {}", shorten(arg))),
        }
    }
    if help {
        return Ok(Command::Help);
    }
    if version {
        return Ok(Command::Version);
    }
    if json && csv {
        return Err("--json and --csv cannot be combined".into());
    }
    a.format = if json {
        Format::Json
    } else if csv {
        Format::Csv
    } else {
        Format::Table
    };
    if broadcast.is_some() && wake.is_none() {
        return Err("--broadcast needs --wake".into());
    }
    if let Some(mac) = wake {
        if list || a.target.is_some() {
            return Err("--wake cannot be combined with a scan".into());
        }
        if !mac.is_device() {
            return Err(format!("--wake: {mac} is not a device address"));
        }
        return Ok(Command::Wake { mac, broadcast });
    }
    if list {
        if a.target.is_some() {
            return Err("--list-adapters takes no target".into());
        }
        return Ok(Command::ListAdapters { json });
    }
    Ok(Command::Scan(Box::new(a)))
}

fn set_target(a: &mut ScanArgs, v: &str) -> Result<(), String> {
    if a.target.is_some() {
        return Err(format!("unexpected argument: {}", shorten(v)));
    }
    let r: RangeSpec = v
        .trim()
        .parse()
        .map_err(|e| format!("not a target ({e}): {}", shorten(v)))?;
    a.target = Some(r);
    Ok(())
}

fn number(name: &str, v: &str, min: u32, max: u32) -> Result<u32, String> {
    let n: u32 = v
        .trim()
        .parse()
        .map_err(|_| format!("{name}: not a number: {}", shorten(v)))?;
    if !(min..=max).contains(&n) {
        return Err(format!("{name}: {n} is outside {min}..={max}"));
    }
    Ok(n)
}

/// A user string cut for an error message.
fn shorten(s: &str) -> String {
    let mut out: String = s.chars().filter(|c| !c.is_control()).take(60).collect();
    if s.chars().count() > 60 {
        out.push('…');
    }
    out
}

/// Where [`run_cli_with`] writes and what it reads besides the arguments.
pub struct CliIo<'a> {
    /// The report.
    pub out: &'a mut dyn Write,
    /// Errors, progress, trace.
    pub err: &'a mut dyn Write,
    /// Set by Ctrl+C: the scan is cancelled and partial results printed.
    pub interrupt: Arc<AtomicBool>,
    /// The default of `--progress` (stderr is a terminal).
    pub terminal: bool,
    /// The known store's directory; `None` = [`store::data_dir`].
    pub data_dir: Option<PathBuf>,
    /// Extra lines for `--trace` after the scan (backend counters).
    pub backend_stats: Option<Box<dyn Fn() -> String + 'a>>,
}

/// Runs the CLI with the arguments after the program name and returns the
/// process exit code (see the module docs). Creates the Windows backend
/// and the Ctrl+C handler.
pub fn run_cli(args: &[String]) -> i32 {
    let cmd = match parse_args(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("lanring: {e}\n(see lanring-cli --help)");
            return EXIT_USAGE;
        }
    };
    if matches!(cmd, Command::Help | Command::Version) {
        // No backend needed.
        let mut out = std::io::stdout().lock();
        let mut err = std::io::stderr().lock();
        let mut io = CliIo {
            out: &mut out,
            err: &mut err,
            interrupt: Arc::new(AtomicBool::new(false)),
            terminal: false,
            data_dir: None,
            backend_stats: None,
        };
        return execute(cmd, &(Arc::new(NoBackend) as Arc<dyn Backend>), &mut io);
    }
    let interrupt = Arc::new(AtomicBool::new(false));
    {
        let flag = Arc::clone(&interrupt);
        // Without a console (or off Windows) there is no Ctrl+C to catch.
        let _ = lanring_win::console::on_ctrl_c(move || flag.store(true, Ordering::SeqCst));
    }
    let win = Arc::new(WinBackend::new());
    if let Command::Scan(a) = &cmd {
        // Second rail: the backend refuses excluded addresses too.
        win.set_exclude(a.opts.exclude.clone());
    }
    let backend: Arc<dyn Backend> = Arc::clone(&win) as Arc<dyn Backend>;
    let code = {
        let mut out = std::io::stdout().lock();
        let mut err = std::io::stderr();
        let stats_src = Arc::clone(&win);
        let mut io = CliIo {
            out: &mut out,
            err: &mut err,
            interrupt,
            terminal: std::io::stderr().is_terminal(),
            data_dir: None,
            backend_stats: Some(Box::new(move || stats_line(&stats_src))),
        };
        let code = execute(cmd, &backend, &mut io);
        let _ = io.out.flush();
        code
    };
    drop(backend);
    drop(win);
    code
}

/// [`run_cli`] over any backend, with explicit output streams (tests).
pub fn run_cli_with(args: &[String], backend: &Arc<dyn Backend>, io: &mut CliIo<'_>) -> i32 {
    match parse_args(args) {
        Ok(cmd) => execute(cmd, backend, io),
        Err(e) => {
            let _ = writeln!(io.err, "lanring: {e}\n(see lanring-cli --help)");
            EXIT_USAGE
        }
    }
}

fn execute(cmd: Command, backend: &Arc<dyn Backend>, io: &mut CliIo<'_>) -> i32 {
    match cmd {
        Command::Help => {
            let _ = io.out.write_all(USAGE.as_bytes());
            EXIT_OK
        }
        Command::Version => {
            let _ = writeln!(io.out, "lanring {VERSION}");
            EXIT_OK
        }
        Command::ListAdapters { json } => list_adapters(backend.as_ref(), json, io),
        Command::Wake { mac, broadcast } => wake(backend.as_ref(), mac, broadcast, io),
        Command::Scan(a) => scan(*a, backend, io),
    }
}

/// A backend for the commands that need none.
struct NoBackend;

impl Backend for NoBackend {
    fn now_us(&self) -> u64 {
        0
    }
    fn adapters(&self) -> std::io::Result<Vec<Adapter>> {
        Ok(Vec::new())
    }
    fn computer_name(&self) -> String {
        String::new()
    }
    fn submit(&self, _: crate::backend::Cmd) {}
    fn next(&self, _: u64) -> Option<crate::backend::Reply> {
        None
    }
}

fn stats_line(w: &WinBackend) -> String {
    let s = w.stats();
    let avg = s
        .neighbor_us_total
        .checked_div(s.neighbor_calls)
        .unwrap_or(0);
    let http: Vec<String> = s
        .http_outcomes
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    format!(
        "backend: neighbor snapshots {} (avg {} us, max {} us, max rows {}); dropped replies {}; udp send errors {} (max send us unicast {} multicast {}); ptr index refused {}; blocked by exclude {}; http [{}]; submit max us [{}]; next late max {} us",
        s.neighbor_calls,
        avg,
        s.neighbor_us_max,
        s.neighbor_rows_max,
        s.dropped_replies,
        s.udp_send_errors,
        s.udp_send_us_max.0,
        s.udp_send_us_max.1,
        s.ptr_index_refused,
        s.blocked,
        http.join(" "),
        s.submit_us_max
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" "),
        s.next_late_us_max
    )
}

// ---------------------------------------------------------------------------
// --list-adapters, --wake
// ---------------------------------------------------------------------------

fn medium_name(m: Medium) -> String {
    match m {
        Medium::Ethernet => "ethernet".into(),
        Medium::Wifi => "wifi".into(),
        Medium::Other(t) => format!("other({t})"),
    }
}

fn fmt_mac(m: Option<[u8; 6]>) -> String {
    m.map(|b| Mac(b).to_string()).unwrap_or_default()
}

fn list_adapters(backend: &dyn Backend, json: bool, io: &mut CliIo<'_>) -> i32 {
    let adapters = match backend.adapters() {
        Ok(a) => a,
        Err(e) => {
            let _ = writeln!(io.err, "lanring: cannot read the adapters: {e}");
            return EXIT_FAILED;
        }
    };
    let ranked = rank(&adapters);
    let mut order: Vec<(usize, bool)> = ranked.iter().map(|&i| (i, true)).collect();
    for i in 0..adapters.len() {
        if !ranked.contains(&i) {
            order.push((i, false));
        }
    }
    if json {
        let list: Vec<serde_json::Value> = order
            .iter()
            .filter_map(|&(i, usable)| adapters.get(i).map(|a| (a, usable)))
            .enumerate()
            .map(|(n, (a, usable))| {
                json!({
                    "index": a.if_index,
                    "name": a.friendly_name,
                    "description": a.description,
                    "default": n == 0 && usable,
                    "usable": usable,
                    "up": a.oper_up,
                    "medium": medium_name(a.medium),
                    "mac": a.mac.map(|b| Mac(b).to_string()),
                    "ipv4": a.ipv4.iter().map(|(ip, p)| format!("{ip}/{p}")).collect::<Vec<_>>(),
                    "gateways": a.gateways,
                    "dns": a.dns,
                    "dns_suffix": a.dns_suffix,
                    "metric": a.metric,
                    "hardware": a.hardware,
                    "tunnel": a.tunnel,
                    "vm_switch": a.is_vm_switch(),
                    "link_speed_bps": a.link_speed_bps,
                })
            })
            .collect();
        let text = serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into());
        let _ = writeln!(io.out, "{text}");
        return EXIT_OK;
    }
    let mut rows = vec![[
        String::new(),
        "index".to_string(),
        "name".into(),
        "medium".into(),
        "ipv4".into(),
        "gateway".into(),
        "dns".into(),
        "metric".into(),
        "mac".into(),
    ]];
    for (n, &(i, usable)) in order.iter().enumerate() {
        let Some(a) = adapters.get(i) else { continue };
        let mark = if n == 0 && usable {
            "*"
        } else if usable {
            ""
        } else {
            "-"
        };
        let join = |v: &[Ipv4Addr]| {
            v.iter()
                .map(Ipv4Addr::to_string)
                .collect::<Vec<_>>()
                .join(",")
        };
        rows.push([
            mark.into(),
            a.if_index.to_string(),
            a.friendly_name.clone(),
            medium_name(a.medium),
            a.ipv4
                .iter()
                .map(|(ip, p)| format!("{ip}/{p}"))
                .collect::<Vec<_>>()
                .join(","),
            join(&a.gateways),
            join(&a.dns),
            a.metric.to_string(),
            fmt_mac(a.mac),
        ]);
    }
    let _ = io.out.write_all(table(&rows).as_bytes());
    let _ = writeln!(
        io.out,
        "* = scanned by default; - = not usable (down, no IPv4 or loopback)"
    );
    EXIT_OK
}

fn wake(backend: &dyn Backend, mac: Mac, broadcast: Option<Ipv4Addr>, io: &mut CliIo<'_>) -> i32 {
    let to = broadcast.unwrap_or_else(|| {
        backend
            .adapters()
            .ok()
            .and_then(|a| {
                let first = rank(&a).first().copied()?;
                let (ip, prefix) = a.get(first)?.ipv4.first().copied()?;
                Ipv4Net::new(ip, prefix).broadcast()
            })
            .unwrap_or(Ipv4Addr::BROADCAST)
    });
    let packet = lanring_core::proto::wol::magic_packet(mac);
    match lanring_win::wol::send_broadcast(
        &packet,
        to,
        lanring_win::wol::WOL_PORT,
        lanring_win::wol::DEFAULT_REPEATS,
        lanring_win::wol::DEFAULT_GAP_MS,
    ) {
        Ok(()) => {
            let _ = writeln!(
                io.out,
                "sent Wake-on-LAN for {mac} to {to}:{} ({} packets)",
                lanring_win::wol::WOL_PORT,
                lanring_win::wol::DEFAULT_REPEATS
            );
            EXIT_OK
        }
        Err(e) => {
            let _ = writeln!(io.err, "lanring: Wake-on-LAN failed: {e}");
            EXIT_FAILED
        }
    }
}

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------

fn find_adapter<'a>(adapters: &'a [Adapter], want: &str) -> Option<&'a Adapter> {
    let want = want.trim();
    if let Ok(n) = want.parse::<u32>()
        && let Some(a) = adapters.iter().find(|a| a.if_index == n)
    {
        return Some(a);
    }
    adapters
        .iter()
        .find(|a| a.friendly_name.eq_ignore_ascii_case(want))
}

fn scan(a: ScanArgs, backend: &Arc<dyn Backend>, io: &mut CliIo<'_>) -> i32 {
    let mut req = ScanRequest {
        target: a.target.map_or(Target::Auto, Target::Range),
        adapter: None,
        opts: a.opts.clone(),
        known: None,
    };
    if let Some(want) = &a.adapter {
        let adapters = match backend.adapters() {
            Ok(v) => v,
            Err(e) => {
                let _ = writeln!(io.err, "lanring: cannot read the adapters: {e}");
                return EXIT_FAILED;
            }
        };
        let Some(ad) = find_adapter(&adapters, want) else {
            let _ = writeln!(
                io.err,
                "lanring: no adapter named or numbered {} (see --list-adapters)",
                shorten(want)
            );
            return EXIT_FAILED;
        };
        match req.target {
            Target::Range(_) => req.adapter = Some(ad.luid),
            _ => req.target = Target::Adapter(ad.luid),
        }
    }

    // The known store.
    let mut known: Option<(KnownFile, KnownStore)> = None;
    if a.known {
        let dir = io.data_dir.clone().or_else(store::data_dir);
        let Some(dir) = dir else {
            let _ = writeln!(
                io.err,
                "lanring: no data directory (%APPDATA% or LANRING_DATA_DIR)"
            );
            return EXIT_FAILED;
        };
        let file = KnownFile::new(dir.join(store::FILE_NAME));
        match file.load() {
            Ok((s, report)) => {
                if let LoadReport::Corrupt { moved_to, error } = report {
                    let _ = writeln!(
                        io.err,
                        "lanring: known.json was not readable ({error}); moved to {}",
                        moved_to.display()
                    );
                }
                req.known = Some(Arc::new(s.clone()));
                known = Some((file, s));
            }
            Err(e) => {
                let _ = writeln!(io.err, "lanring: {e}");
                return EXIT_FAILED;
            }
        }
    }

    let started_unix = store::now_unix();
    let mut job = match ScanJob::start(Arc::clone(backend), req, Arc::new(|| {})) {
        Ok(j) => j,
        Err(e) => {
            let _ = writeln!(io.err, "lanring: {e}");
            return e.exit_code();
        }
    };
    let progress = a.progress.unwrap_or(io.terminal);
    let summary = follow(&mut job, progress, a.trace, io);
    drop(job);
    if a.trace
        && let Some(f) = &io.backend_stats
    {
        let line = f();
        let _ = writeln!(io.err, "{line}");
    }

    // Record, then join with the store.
    let mut net_known: Option<KnownNetwork> = None;
    // A `--remember` whose save failed: the report is still printed, but
    // the run did not do what was asked (exit 1).
    let mut save_failed = false;
    if let Some((file, mut store_data)) = known {
        if a.remember && !summary.cancelled {
            match file.record(&mut store_data, &summary, store::now_unix()) {
                Ok(Some(o)) => {
                    if progress || a.trace {
                        let _ = writeln!(
                            io.err,
                            "known.json: {} devices seen, {} new{}",
                            o.seen,
                            o.new_devices.len(),
                            if o.baseline {
                                " (first scan: baseline)"
                            } else {
                                ""
                            }
                        );
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    let _ = writeln!(io.err, "lanring: cannot save known.json: {e}");
                    save_failed = true;
                }
            }
        }
        net_known = summary
            .identity
            .as_ref()
            .and_then(|i| store_data.network_for(i))
            .cloned();
    }

    print_report(&a, &summary, net_known.as_ref(), started_unix, io);

    if summary.cancelled {
        EXIT_INTERRUPTED
    } else if save_failed
        || summary
            .notes
            .iter()
            .any(|n| matches!(n, Note::IcmpUnavailable(_)))
    {
        EXIT_FAILED
    } else {
        EXIT_OK
    }
}

/// Reads the job's events until `Done`, printing progress / trace lines
/// and cancelling on Ctrl+C.
fn follow(job: &mut ScanJob, progress: bool, trace: bool, io: &mut CliIo<'_>) -> ScanSummary {
    let mut cancelled = false;
    let mut last_phase: Option<(Phase, u32)> = None;
    let mut last_print_us: u64 = 0;
    loop {
        if !cancelled && io.interrupt.load(Ordering::SeqCst) {
            cancelled = true;
            job.cancel();
            if progress || trace {
                let _ = writeln!(io.err, "interrupted: cancelling");
            }
        }
        let Some(ev) = job.recv_timeout(Duration::from_millis(50)) else {
            if job.is_finished() {
                // The thread ended without a Done we saw (not expected):
                // its summary, or an empty cancelled one if it died. Never
                // spin on the closed channel.
                let mut j_summary = None;
                for ev in job.try_iter() {
                    if let ScanEvent::Done(s) = ev {
                        j_summary = Some(*s);
                    }
                }
                return j_summary.unwrap_or_else(|| job.join());
            }
            continue;
        };
        let t = ev.at_us as f64 / 1e6;
        match ev.event {
            ScanEvent::Started {
                network,
                range,
                link,
                batches,
                addresses,
            } => {
                if progress || trace {
                    let on = network
                        .as_ref()
                        .map(|n| format!(" on {} ({}/{})", n.adapter, n.ip, n.net.prefix()))
                        .unwrap_or_default();
                    let _ = writeln!(
                        io.err,
                        "[{t:6.2} s] scanning {range}{on}, {}, {addresses} addresses in {batches} batch(es)",
                        link.as_str()
                    );
                }
            }
            ScanEvent::HostFound(h) => {
                if trace {
                    let _ = writeln!(
                        io.err,
                        "[{t:6.3} s] found {} {} by {} mac {}",
                        h.ip,
                        h.state.as_str(),
                        h.alive_by.names().join(","),
                        h.mac.map(|m| m.to_string()).unwrap_or_else(|| "-".into())
                    );
                }
            }
            ScanEvent::HostUpdated(h) => {
                if trace {
                    let _ = writeln!(
                        io.err,
                        "[{t:6.3} s] updated {} {} by {} name {}",
                        h.ip,
                        h.state.as_str(),
                        h.alive_by.names().join(","),
                        h.display_name(None).unwrap_or_else(|| "-".into())
                    );
                }
            }
            ScanEvent::Progress(p) => {
                let key = (p.phase, p.batch);
                let due = last_phase != Some(key) || ev.at_us >= last_print_us + 1_000_000;
                if trace || (progress && due) {
                    last_phase = Some(key);
                    last_print_us = ev.at_us;
                    let _ = writeln!(
                        io.err,
                        "[{t:6.2} s] {} batch {}/{}: {}/{}, {} alive",
                        p.phase.as_str(),
                        p.batch,
                        p.batches,
                        p.done,
                        p.total,
                        p.alive
                    );
                }
            }
            ScanEvent::Note(n) => {
                if progress || trace {
                    let _ = writeln!(io.err, "[{t:6.2} s] note: {n}");
                }
            }
            ScanEvent::Done(s) => {
                if progress || trace {
                    let _ = writeln!(io.err, "{}", summary_line(&s));
                }
                return *s;
            }
        }
    }
}

/// One line about a finished scan (stderr).
pub fn summary_line(s: &ScanSummary) -> String {
    let p = &s.per_source;
    let alive_set = p
        .alive_set_ms
        .map(|ms| format!(" (alive set at {:.2} s)", ms as f64 / 1000.0))
        .unwrap_or_default();
    format!(
        "{} in {:.2} s{alive_set}: {} alive, {} unconfirmed; evidence arp {} icmp {} tcp {} udp {}; names nbns {} mdns {} dns {} ssdp {} (named {}); sent {} echo, {} udp, {} tcp, {} ptr, {} http, {} snapshots; multicast replies {}; echo no answer {}; guard blocked {}",
        if s.cancelled { "cancelled" } else { "done" },
        s.elapsed_ms as f64 / 1000.0,
        s.alive,
        p.unconfirmed,
        p.alive_arp,
        p.alive_icmp,
        p.alive_tcp,
        p.alive_udp,
        p.names_nbns,
        p.names_mdns,
        p.names_dns,
        p.names_ssdp,
        p.named,
        p.sent_ping,
        p.sent_udp,
        p.sent_tcp,
        p.sent_ptr,
        p.sent_http,
        p.neighbor_polls,
        p.multicast_replies,
        p.echo_no_answer,
        p.guard_blocked,
    )
}

/// What a row adds to its host, owned.
struct RowMeta {
    custom: Option<String>,
    first_seen: Option<i64>,
    last_seen: Option<i64>,
    new: bool,
}

fn print_report(
    a: &ScanArgs,
    s: &ScanSummary,
    known: Option<&KnownNetwork>,
    started_unix: i64,
    io: &mut CliIo<'_>,
) {
    let now = store::now_unix();
    let mut hosts: Vec<Host> = s.hosts.clone();
    if a.known || a.all {
        hosts.extend(s.offline.iter().cloned());
    }
    if a.all {
        let have: HashSet<Ipv4Addr> = hosts.iter().map(|h| h.ip).collect();
        hosts.extend(
            s.range
                .hosts()
                .filter(|ip| !have.contains(ip))
                .map(Host::new),
        );
    }
    hosts.sort_by_key(|h| (u32::from(h.ip), h.state == HostState::OfflineKnown));
    let metas: Vec<RowMeta> = hosts
        .iter()
        .map(|h| {
            let dev = known.and_then(|n| n.find_host(h));
            let alive = h.state == HostState::Alive;
            RowMeta {
                custom: dev.and_then(|d| d.custom_name.clone()),
                first_seen: dev
                    .map(|d| d.first_seen)
                    .or((known.is_some() && alive).then_some(now)),
                last_seen: if alive && known.is_some() {
                    Some(now)
                } else {
                    dev.map(|d| d.last_seen)
                },
                new: alive && known.is_some_and(|n| n.is_new(h)),
            }
        })
        .collect();
    let rows: Vec<ExportHost<'_>> = hosts
        .iter()
        .zip(&metas)
        .map(|(h, m)| ExportHost {
            host: h,
            meta: HostMeta {
                vendor: h.mac.and_then(oui::vendor).map(oui::short_vendor),
                custom_name: m.custom.as_deref(),
                first_seen: m.first_seen,
                last_seen: m.last_seen,
                new: m.new,
            },
        })
        .collect();
    let suffix = s
        .network
        .as_ref()
        .map(|n| n.dns_suffix.clone())
        .filter(|x| !x.is_empty());
    let text = match a.format {
        Format::Json => {
            let meta = ScanMeta {
                tool: format!("lanring {VERSION}"),
                started: started_unix,
                elapsed_ms: s.elapsed_ms,
                cancelled: s.cancelled,
                network: s
                    .network
                    .as_ref()
                    .map(|n| NetworkMeta {
                        adapter: n.adapter.clone(),
                        ip: Some(n.ip),
                        prefix: Some(n.net.prefix()),
                        gateway: n.gateway,
                        dns: n.dns.clone(),
                    })
                    .unwrap_or_default(),
                range: s.range.to_string(),
                link: s.link.as_str().to_string(),
                notes: s.notes.iter().map(|n| n.name().to_string()).collect(),
                dns_suffix: suffix.clone(),
            };
            let mut t = export::to_json(&meta, &rows);
            t.push('\n');
            t
        }
        Format::Csv => export::to_csv(&rows, suffix.as_deref()),
        Format::Table => human(s, &rows, suffix.as_deref()),
    };
    let _ = io.out.write_all(text.as_bytes());
}

fn human(s: &ScanSummary, rows: &[ExportHost<'_>], suffix: Option<&str>) -> String {
    let mut out = String::new();
    if let Some(n) = &s.network {
        let gw = n
            .gateway
            .map(|g| format!(", gateway {g}"))
            .unwrap_or_default();
        out.push_str(&format!(
            "LanRing {VERSION}: {} on {} ({}/{}{gw}), {}\n",
            s.range,
            n.adapter,
            n.ip,
            n.net.prefix(),
            s.link.as_str()
        ));
    } else {
        out.push_str(&format!(
            "LanRing {VERSION}: {}, {}\n",
            s.range,
            s.link.as_str()
        ));
    }
    let mut cells = vec![[
        "ip".to_string(),
        "state".into(),
        "mac".into(),
        "vendor".into(),
        "name".into(),
        "kind".into(),
        "rtt".into(),
        "open ports".into(),
    ]];
    for r in rows {
        let h = r.host;
        let mut state = h.state.as_str().to_string();
        if h.is_self {
            state.push_str(" (self)");
        } else if h.is_gateway {
            state.push_str(" (gw)");
        }
        if r.meta.new {
            state.push_str(" new");
        }
        let mac = match h.mac {
            Some(m) if m.is_local_admin() => format!("{m} (private)"),
            Some(m) => m.to_string(),
            None => String::new(),
        };
        let name = h
            .best_name(r.meta.custom_name, suffix)
            .map(|(n, _)| n)
            .unwrap_or_default();
        let open: Vec<u16> = h.open_ports().collect();
        cells.push([
            h.ip.to_string(),
            state,
            mac,
            clip(r.meta.vendor.unwrap_or(""), 20),
            clip(&name, 32),
            if h.state == HostState::NoResponse {
                String::new()
            } else {
                h.kind.as_str().to_string()
            },
            h.rtt_ms.map(|v| format!("{v:.1} ms")).unwrap_or_default(),
            clip(&format_port_list(&open), 40),
        ]);
    }
    out.push_str(&table(&cells));
    let unconfirmed = s
        .hosts
        .iter()
        .filter(|h| h.state == HostState::Unconfirmed)
        .count();
    out.push_str(&format!(
        "{} alive, {unconfirmed} unconfirmed, {} addresses, {:.1} s{}\n",
        s.alive,
        s.range.host_count(),
        s.elapsed_ms as f64 / 1000.0,
        if s.cancelled {
            " (cancelled: partial results)"
        } else {
            ""
        }
    ));
    if !s.notes.is_empty() {
        let notes: Vec<String> = s.notes.iter().map(Note::to_string).collect();
        out.push_str(&format!("notes: {}\n", notes.join(", ")));
    }
    out
}

/// At most `n` characters of `s` (an ellipsis marks the cut).
fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let mut out: String = s.chars().take(n.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Left-aligned columns separated by two spaces.
fn table<const N: usize>(rows: &[[String; N]]) -> String {
    let mut widths = [0usize; N];
    for r in rows {
        for (w, c) in widths.iter_mut().zip(r) {
            *w = (*w).max(c.chars().count());
        }
    }
    let mut out = String::new();
    for r in rows {
        let mut line = String::new();
        for (i, (c, w)) in r.iter().zip(widths).enumerate() {
            if i > 0 {
                line.push_str("  ");
            }
            line.push_str(c);
            let pad = w.saturating_sub(c.chars().count());
            line.extend(std::iter::repeat_n(' ', pad));
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn parses_options() {
        let Command::Scan(a) = parse_args(&args(
            "--cli 192.168.77.0/24 --json --ports=22,80 --timeout 600 --exclude 192.168.77.251 --exclude=aa:bb:cc:dd:ee:ff --gentle --no-dns",
        ))
        .unwrap() else {
            panic!("not a scan")
        };
        assert_eq!(a.format, Format::Json);
        assert_eq!(a.opts.ports, vec![22, 80]);
        assert_eq!(a.opts.tcp_timeout_ms, Some(600));
        assert_eq!(a.opts.icmp_timeout_ms, 1000);
        assert!(a.opts.exclude.contains_ip(Ipv4Addr::new(192, 168, 77, 251)));
        assert_eq!(a.opts.exclude.macs.len(), 1);
        assert!(a.opts.gentle && !a.opts.dns && a.opts.names);
        assert_eq!(
            a.target,
            Some("192.168.77.0/24".parse::<RangeSpec>().unwrap())
        );
    }

    #[test]
    fn usage_errors() {
        for bad in [
            "--bogus",
            "--json --csv",
            "--timeout",
            "--timeout 5",
            "--ports 0",
            "--max-hosts 70000",
            "--exclude nonsense",
            "a.b.c.d",
            "10.0.0.0/24 10.0.1.0/24",
            "--broadcast 10.0.0.255",
            "--wake 00:00:00:00:00:00",
            "--json=1",
        ] {
            assert!(parse_args(&args(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn other_commands() {
        assert_eq!(parse_args(&args("--cli -h")).unwrap(), Command::Help);
        assert_eq!(parse_args(&args("--version")).unwrap(), Command::Version);
        assert_eq!(
            parse_args(&args("--list-adapters --json")).unwrap(),
            Command::ListAdapters { json: true }
        );
        assert_eq!(
            parse_args(&args(
                "--wake 02-00-00-00-00-01 --broadcast 127.255.255.255"
            ))
            .unwrap(),
            Command::Wake {
                mac: "02:00:00:00:00:01".parse().unwrap(),
                broadcast: Some(Ipv4Addr::new(127, 255, 255, 255)),
            }
        );
        let Command::Scan(a) = parse_args(&args("--no-ports --no-names")).unwrap() else {
            panic!()
        };
        assert!(a.opts.ports.is_empty() && !a.opts.names && !a.opts.dns && a.target.is_none());
    }

    #[test]
    fn table_aligns() {
        let t = table(&[["a".to_string(), "bb".into()], ["ccc".into(), "d".into()]]);
        assert_eq!(t, "a    bb\nccc  d\n");
        assert_eq!(clip("abcdef", 4), "abc…");
    }
}
