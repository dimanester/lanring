//! The command line (`cli::run_cli_with`): over the simulator on every
//! platform (parsing, output formats, exit codes, the known store,
//! cancellation), and over the real `WinBackend` on the Windows host
//! (opt-in `LANRING_NET_TESTS=1`; own IP only, no multicast, no DNS).

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use lanring_engine::Backend;
use lanring_engine::cli::{
    CliIo, EXIT_FAILED, EXIT_INTERRUPTED, EXIT_OK, EXIT_REFUSED, EXIT_USAGE, run_cli_with,
};
use lanring_engine::sim::{SimBackend, unicast_recipients};
use serde_json::Value;

struct Run {
    code: i32,
    out: String,
    err: String,
}

fn run_on(
    backend: &Arc<dyn Backend>,
    args: &str,
    interrupt: bool,
    data_dir: Option<PathBuf>,
) -> Run {
    let args: Vec<String> = args.split_whitespace().map(String::from).collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = {
        let mut io = CliIo {
            out: &mut out,
            err: &mut err,
            interrupt: Arc::new(AtomicBool::new(interrupt)),
            terminal: false,
            data_dir,
            backend_stats: None,
        };
        run_cli_with(&args, backend, &mut io)
    };
    Run {
        code,
        out: String::from_utf8(out).expect("utf-8 stdout"),
        err: String::from_utf8(err).expect("utf-8 stderr"),
    }
}

fn sim() -> (Arc<SimBackend>, Arc<dyn Backend>) {
    let s = Arc::new(SimBackend::demo(42, false));
    let b: Arc<dyn Backend> = s.clone();
    (s, b)
}

fn json(out: &str) -> Value {
    serde_json::from_str(out).expect("valid JSON")
}

/// A fresh scratch directory for known.json.
fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "lanring-cli-test-{name}-{}-{}",
        std::process::id(),
        lanring_engine::store::now_unix()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("scratch dir");
    d
}

#[test]
fn json_scan_honors_excludes() {
    let (s, b) = sim();
    let r = run_on(
        &b,
        "--cli --json --exclude 192.168.77.251,192.168.77.1",
        false,
        None,
    );
    assert_eq!(r.code, EXIT_OK, "{}", r.err);
    let v = json(&r.out);
    assert_eq!(v["schema"], 1);
    assert_eq!(v["cancelled"], false);
    assert_eq!(v["range"], "192.168.77.0/24");
    assert_eq!(v["link"], "on_link");
    let hosts = v["hosts"].as_array().expect("hosts");
    assert!(hosts.len() >= 30, "{} hosts", hosts.len());
    let sent = unicast_recipients(&s.cmd_log());
    assert!(!sent.contains(&Ipv4Addr::new(192, 168, 77, 251)));
    assert!(!sent.contains(&Ipv4Addr::new(192, 168, 77, 1)));
}

#[test]
fn table_and_csv() {
    let (_, b) = sim();
    let t = run_on(&b, "--no-ports --progress", false, None);
    assert_eq!(t.code, EXIT_OK);
    assert!(t.out.starts_with("LanRing "), "{}", t.out);
    assert!(t.out.contains(" alive, "));
    assert!(t.err.contains("scanning 192.168.77.0/24"));
    assert!(t.err.contains("done in "));
    let (_, b) = sim();
    let c = run_on(&b, "--csv --no-http", false, None);
    assert_eq!(c.code, EXIT_OK);
    assert!(c.out.starts_with(lanring_core::export::CSV_HEADER));
    assert!(c.out.lines().count() > 30);
}

#[test]
fn all_lists_every_address() {
    let (_, b) = sim();
    let r = run_on(&b, "--json --all --no-ports", false, None);
    assert_eq!(r.code, EXIT_OK);
    let v = json(&r.out);
    let hosts = v["hosts"].as_array().expect("hosts");
    assert!(hosts.len() >= 254, "{}", hosts.len());
    assert!(hosts.iter().any(|h| h["state"] == "no_response"));
}

#[test]
fn exit_codes() {
    let (_, b) = sim();
    assert_eq!(run_on(&b, "--bogus", false, None).code, EXIT_USAGE);
    assert_eq!(run_on(&b, "--timeout x", false, None).code, EXIT_USAGE);
    // Public range without --allow-public, too many hosts: refused before
    // anything is sent.
    let (s, b) = sim();
    assert_eq!(run_on(&b, "203.0.113.0/24", false, None).code, EXIT_REFUSED);
    assert_eq!(
        run_on(&b, "--max-hosts 100", false, None).code,
        EXIT_REFUSED
    );
    assert_eq!(run_on(&b, "127.0.0.1", false, None).code, EXIT_REFUSED);
    assert!(unicast_recipients(&s.cmd_log()).is_empty());
    let r = run_on(&b, "--adapter NoSuchAdapter", false, None);
    assert_eq!(r.code, EXIT_FAILED);
    assert!(r.err.contains("NoSuchAdapter"));
    assert_eq!(run_on(&b, "--version", false, None).code, EXIT_OK);
    let h = run_on(&b, "-h", false, None);
    assert_eq!(h.code, EXIT_OK);
    assert!(h.out.contains("Exit codes"));
}

#[test]
fn interrupt_prints_partial_results() {
    let s = Arc::new(SimBackend::demo_realtime(42, false, 1.0));
    let b: Arc<dyn Backend> = s;
    let start = std::time::Instant::now();
    let r = run_on(&b, "--json", true, None);
    assert_eq!(r.code, EXIT_INTERRUPTED);
    assert_eq!(json(&r.out)["cancelled"], true);
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn adapters_by_name_and_list() {
    let (s, b) = sim();
    let name = s.network().adapter.friendly_name.clone();
    let idx = s.network().adapter.if_index;
    let r = run_on(
        &b,
        &format!("--json --no-ports --adapter {idx}"),
        false,
        None,
    );
    assert_eq!(r.code, EXIT_OK, "{}", r.err);
    assert_eq!(json(&r.out)["network"]["adapter"], name.as_str());
    let l = run_on(&b, "--list-adapters --json", false, None);
    assert_eq!(l.code, EXIT_OK);
    let v = json(&l.out);
    assert_eq!(v[0]["default"], true);
    assert_eq!(v[0]["index"], idx);
    let t = run_on(&b, "--list-adapters", false, None);
    assert!(t.out.contains(&name));
}

#[test]
fn remember_then_known() {
    let dir = scratch("known");
    let (_, b) = sim();
    let first = run_on(&b, "--json --no-ports --remember", false, Some(dir.clone()));
    assert_eq!(first.code, EXIT_OK, "{}", first.err);
    assert!(dir.join("known.json").exists());
    // The first scan is the baseline: nothing is new.
    let v = json(&first.out);
    let hosts = v["hosts"].as_array().expect("hosts");
    assert!(hosts.iter().all(|h| h["new"] == false));
    assert!(hosts.iter().any(|h| h["first_seen"].is_i64()));
    let (_, b) = sim();
    let second = run_on(&b, "--json --no-ports --known", false, Some(dir.clone()));
    assert_eq!(second.code, EXIT_OK);
    let v = json(&second.out);
    assert!(
        v["hosts"]
            .as_array()
            .expect("hosts")
            .iter()
            .all(|h| h["new"] == false)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--remember` whose save fails still prints the results, but exits 1
/// (it did not do what was asked).
#[test]
fn remember_that_cannot_save_exits_1() {
    let dir = scratch("known-ro");
    std::fs::create_dir_all(&dir).expect("scratch dir");
    // The save writes `known.json.tmp-<pid>-<serial>` first: directories
    // with those names make every save of this process fail, while the
    // load (no known.json yet) still works.
    for serial in 0..512 {
        let tmp = dir.join(format!("known.json.tmp-{}-{serial}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("blocker dir");
    }
    let (_, b) = sim();
    let r = run_on(&b, "--json --no-ports --remember", false, Some(dir.clone()));
    assert_eq!(r.code, EXIT_FAILED, "{}", r.err);
    assert!(r.err.contains("cannot save known.json"), "{}", r.err);
    // The report is complete all the same.
    let v = json(&r.out);
    assert!(!v["hosts"].as_array().expect("hosts").is_empty());
    assert!(!dir.join("known.json").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Windows host (opt-in): the CLI over the real backend, own IP only.
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod host {
    use super::*;
    use lanring_engine::WinBackend;

    fn enabled() -> bool {
        std::env::var("LANRING_NET_TESTS").is_ok_and(|v| !v.is_empty() && v != "0")
    }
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

    fn own_ip() -> Ipv4Addr {
        let a = lanring_win::adapters::adapters().expect("adapters");
        let i = *lanring_win::adapters::rank(&a).first().expect("an adapter");
        a[i].ipv4.first().expect("IPv4").0
    }

    fn win() -> Arc<dyn Backend> {
        Arc::new(WinBackend::new())
    }

    #[test]
    fn list_adapters_and_usage() {
        if !enabled() {
            skip("set LANRING_NET_TESTS=1");
            return;
        }
        let b = win();
        let r = run_on(&b, "--list-adapters --json", false, None);
        assert_eq!(r.code, EXIT_OK, "{}", r.err);
        let v = json(&r.out);
        assert!(v.as_array().is_some_and(|a| !a.is_empty()));
        assert_eq!(v[0]["default"], true);
        assert_eq!(run_on(&b, "--ports 99999", false, None).code, EXIT_USAGE);
    }

    /// A one-address scan of this PC's own IP: no names (so no multicast
    /// and no DNS), ports on the own IP only.
    #[test]
    fn scan_own_ip() {
        if !enabled() {
            skip("set LANRING_NET_TESTS=1");
            return;
        }
        let ip = own_ip();
        let b = win();
        let r = run_on(
            &b,
            &format!("{ip} --json --no-names --ports 135,445,1 --trace"),
            false,
            None,
        );
        assert_eq!(r.code, EXIT_OK, "{}", r.err);
        let v = json(&r.out);
        let hosts = v["hosts"].as_array().expect("hosts");
        assert_eq!(hosts.len(), 1, "{}", r.out);
        assert_eq!(hosts[0]["self"], true);
        assert_eq!(hosts[0]["ip"], ip.to_string());
        assert!(v["elapsed_ms"].as_u64().is_some_and(|ms| ms < 11_000));
        eprintln!("{}", r.err);
    }

    #[test]
    fn interrupted_own_ip_scan() {
        if !enabled() {
            skip("set LANRING_NET_TESTS=1");
            return;
        }
        let ip = own_ip();
        let b = win();
        let r = run_on(&b, &format!("{ip} --json --no-names"), true, None);
        assert_eq!(r.code, EXIT_INTERRUPTED);
        assert_eq!(json(&r.out)["cancelled"], true);
    }
}
