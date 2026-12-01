//! Helpers shared by the engine's simulator tests.

#![allow(dead_code)]

use std::net::Ipv4Addr;
use std::sync::Arc;

use lanring_engine::sim::{LoggedCmd, SimBackend, SimNetwork, SimOptions};
use lanring_engine::{ScanEvent, ScanJob, ScanRequest, ScanSummary, TimedEvent};

/// Runs one scan to its end on `sim`; returns the summary and every event.
pub fn run(sim: &Arc<SimBackend>, req: ScanRequest) -> (ScanSummary, Vec<TimedEvent>) {
    let mut job = ScanJob::start(sim.clone(), req, Arc::new(|| {})).expect("scan starts");
    let summary = job.join();
    let events: Vec<TimedEvent> = job.try_iter_timed().collect();
    (summary, events)
}

/// A demo simulator with instant time.
pub fn demo(seed: u64) -> Arc<SimBackend> {
    Arc::new(SimBackend::demo(seed, false))
}

/// A simulator over a network built by `f` from the demo /24.
pub fn custom(seed: u64, wide: bool, f: impl FnOnce(&mut SimNetwork)) -> Arc<SimBackend> {
    let mut net = SimNetwork::demo(seed, wide);
    f(&mut net);
    Arc::new(SimBackend::new(net, SimOptions::default()))
}

/// Milliseconds of a timed event.
pub fn ms(e: &TimedEvent) -> u64 {
    e.at_us / 1000
}

/// The first time (ms after start) a host event for `ip` shows it alive.
pub fn alive_at(events: &[TimedEvent], ip: Ipv4Addr) -> Option<u64> {
    events.iter().find_map(|e| match &e.event {
        ScanEvent::HostFound(h) | ScanEvent::HostUpdated(h) if h.ip == ip && h.is_alive() => {
            Some(ms(e))
        }
        _ => None,
    })
}

/// Commands whose packets went to `ip` (unicast only).
pub fn cmds_to(log: &[LoggedCmd], ip: Ipv4Addr) -> Vec<&LoggedCmd> {
    log.iter()
        .filter(|c| c.cmd.recipients().contains(&ip) || c.cmd.target() == Some(ip))
        .collect()
}
