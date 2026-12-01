//! # lanring-engine
//!
//! The scan pipeline: picks the network, sweeps it (ICMP plus the neighbor
//! table), resolves names, probes ports and fetches page titles, and streams
//! events to the GUI or the CLI. It talks to the network only through a
//! backend trait with two implementations, the real Windows one (over
//! `lanring-win`) and a simulator with virtual time (over the demo network
//! of `lanring-core`) used by the tests and by `--demo`. See `SPEC.md` and
//! the crate README.
//!
//! * [`backend`]: the [`Backend`] trait, [`Cmd`] and [`Reply`].
//! * [`scan`]: [`ScanJob`], the request, options, events and summary.
//! * [`pipeline`]: the orchestrator state machine and [`ScanPlan`].
//! * [`sim`]: [`SimBackend`], the virtual-time simulator.
//! * [`store`]: `known.json` on disk.
//! * [`winnet`]: [`WinBackend`], the real network over `lanring-win`.
//! * [`cli`]: the command line ([`run_cli`]; binary `lanring-cli`).
//!
//! The crate has no unsafe code; everything that needs it lives in
//! `lanring-win`.

#![forbid(unsafe_code)]

pub mod backend;
pub mod cli;
pub mod pipeline;
pub mod scan;
pub mod sim;
pub mod store;
pub mod winnet;

pub use backend::{Backend, Cmd, Reply};
pub use pipeline::ScanPlan;
pub use scan::{
    ExcludeList, LinkScope, NetworkInfo, Note, Phase, Progress, ScanEvent, ScanJob, ScanOptions,
    ScanRequest, ScanSummary, SourceStats, StartError, Target, TimedEvent,
};
pub use sim::SimBackend;

pub use winnet::WinBackend;

pub use cli::run_cli;
