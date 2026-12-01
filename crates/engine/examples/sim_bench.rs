//! Prints the simulator figures of `crates/engine/README.md`
//! ("Measurements (simulator)"): virtual and wall time, alive count and
//! command counts of the demo scans. Synthetic data only.
//!
//! `cargo run --release -p lanring-engine --example sim_bench`

use std::sync::Arc;
use std::time::Instant;

use lanring_engine::backend::Cmd;
use lanring_engine::sim::SimBackend;
use lanring_engine::{ScanEvent, ScanJob, ScanOptions, ScanRequest};

fn main() {
    let cases: [(&str, u64, bool, bool); 5] = [
        ("demo /24 seed 42", 42, false, true),
        ("demo /24 seed 7", 7, false, true),
        ("demo /24 seed 1234", 1234, false, true),
        ("demo /24 no ports", 42, false, false),
        ("wide demo /22", 42, true, true),
    ];
    for (label, seed, wide, ports) in cases {
        let sim = Arc::new(SimBackend::demo(seed, wide));
        let mut opts = ScanOptions::default();
        if !ports {
            opts.ports.clear();
        }
        let req = ScanRequest {
            opts,
            ..ScanRequest::default()
        };
        let wall = Instant::now();
        let mut job = match ScanJob::start(sim.clone(), req, Arc::new(|| {})) {
            Ok(j) => j,
            Err(e) => {
                eprintln!("{label}: {e}");
                continue;
            }
        };
        let s = job.join();
        let wall_ms = wall.elapsed().as_secs_f64() * 1000.0;
        let events: Vec<_> = job.try_iter_timed().collect();
        // When the last host got its first name (virtual ms).
        let mut named_by = 0u64;
        let mut named = std::collections::HashSet::new();
        for e in &events {
            if let ScanEvent::HostFound(h) | ScanEvent::HostUpdated(h) = &e.event
                && h.display_name(None).is_some()
                && named.insert(h.ip)
            {
                named_by = named_by.max(e.at_us / 1000);
            }
        }
        let log = sim.cmd_log();
        let count = |f: fn(&Cmd) -> bool| log.iter().filter(|c| f(&c.cmd)).count();
        println!(
            "{label}: alive set {} ms, done {} ms virtual, {wall_ms:.1} ms wall; alive {} \
             (unconfirmed {}), named {} (all by {named_by} ms); commands {} \
             (echo {}, tcp {}, udp {}, ptr {}, http {}, snapshots {})",
            s.per_source.alive_set_ms.unwrap_or(0),
            s.elapsed_ms,
            s.alive,
            s.per_source.unconfirmed,
            s.per_source.named,
            log.len(),
            count(|c| matches!(c, Cmd::Ping { .. })),
            count(|c| matches!(c, Cmd::Tcp { .. })),
            count(|c| matches!(c, Cmd::Udp { .. })),
            count(|c| matches!(c, Cmd::Ptr { .. })),
            count(|c| matches!(c, Cmd::Http { .. })),
            count(|c| matches!(c, Cmd::Neighbors { .. })),
        );
    }
}
