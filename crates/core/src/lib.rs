//! # lanring-core
//!
//! Platform-independent heart of LanRing: everything that can be computed
//! without touching the network. It builds and is tested on Linux. The
//! design of every module is in `SPEC.md` (§1.1).
//!
//! * [`addr`]: IPv4 networks, scan ranges, `/24` batches, address scope.
//! * [`mac`]: MAC addresses.
//! * [`oui`]: the embedded IEEE vendor table.
//! * [`proto`]: bounded builders and parsers for NetBIOS, mDNS, SSDP, HTTP
//!   and Wake-on-LAN packets.
//! * [`ports`]: the default TCP ports, service names and classes.
//! * [`text`]: sanitizing names that came from the network.
//! * [`host`]: the host model and its merge rules.
//! * [`classify`]: device kinds.
//! * [`known`]: remembered networks and devices.
//! * [`export`]: CSV and JSON.
//! * [`synth`]: the deterministic demo network.
//! * [`format`](mod@format): human-readable numbers (uk / en).
//!
//! Rule for every parser in this crate: network input is untrusted and the
//! release build aborts on panic, so parsers never index, unwrap or
//! allocate without a bound; they return `None` or an error instead.

#![forbid(unsafe_code)]

pub mod addr;
pub mod classify;
pub mod export;
pub mod format;
pub mod host;
pub mod known;
pub mod mac;
pub mod oui;
pub mod ports;
pub mod proto;
pub mod synth;
pub mod text;

pub use addr::Ipv4Net;
pub use mac::Mac;

/// UI language for the [`format`](mod@format) helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Lang {
    /// Ukrainian: decimal comma, grouped thousands with a no-break space.
    Uk,
    /// English: decimal point, grouped thousands with a comma.
    En,
}
