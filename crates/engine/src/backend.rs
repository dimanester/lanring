//! The network backend the scan pipeline talks to (SPEC.md §2.1).
//!
//! The orchestrator ([`crate::pipeline`]) never touches the network
//! itself. It sends [`Cmd`]s through [`Backend::submit`] and takes every
//! answer from one inbound stream with [`Backend::next`]. Time comes from
//! [`Backend::now_us`] too, so the simulator ([`crate::sim`]) can run on
//! virtual time and the whole schedule is tested on Linux.
//!
//! The types are the real M1 worker types of `lanring-win` (re-exported
//! here), not the simplified sketch of the SPEC: an [`EchoReply`] carries
//! an [`EchoStatus`] and the caller's token, a [`TcpResult`] a
//! [`TcpState`] that includes `Error(code)`, a [`PtrResult`] a status, and
//! the neighbor table keeps every row with its state and interface.
//!
//! # Contract for implementations
//!
//! * [`Backend::submit`] never blocks for long (queue the work).
//! * Every [`Cmd::Ping`], [`Cmd::Tcp`], [`Cmd::Ptr`] and [`Cmd::Http`]
//!   yields at most one reply carrying the command's `token`; replies may
//!   be lost (a full bounded channel), the pipeline then times the request
//!   out on its own. [`Cmd::Neighbors`] yields one [`Reply::Neighbors`].
//!   [`Cmd::Udp`] yields whatever datagrams come back on that kind's
//!   socket, as [`Reply::Udp`].
//! * [`Cmd::CancelAll`] drops queued work: TCP probes and HTTP requests
//!   that have not finished report nothing, PTR queries may report
//!   cancelled, echoes already in flight still report.
//! * [`Backend::next`] returns the next reply, waiting until `deadline_us`
//!   (in [`Backend::now_us`] time) at most; `None` on timeout or after
//!   [`Backend::wake`].
//! * A backend serves one scan at a time. The pipeline puts a per-job
//!   serial into every token and ignores replies it does not expect, so a
//!   reply left over from an earlier job is harmless.
//!
//! The trait is object safe: the GUI and the CLI hold an
//! `Arc<dyn Backend>`.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

pub use lanring_win::adapters::{Adapter, Medium};
pub use lanring_win::dns::PtrResult;
pub use lanring_win::icmp::{EchoReply, EchoStatus};
pub use lanring_win::neighbors::{Neighbor, NeighborState};
pub use lanring_win::tcp::{PortState as TcpState, TcpResult};
pub use lanring_win::udp::{UdpKind, UdpReply};

use crate::scan::Note;

/// The network as the pipeline sees it. See the module docs for the
/// contract.
pub trait Backend: Send + Sync {
    /// Monotonic time in microseconds (virtual in the simulator). Only
    /// differences matter.
    fn now_us(&self) -> u64;

    /// The IPv4 adapters, as `lanring_win::adapters::adapters()` returns
    /// them (unranked; the pipeline ranks them).
    fn adapters(&self) -> io::Result<Vec<Adapter>>;

    /// This computer's name (`lanring_win::adapters::computer_name()`):
    /// the self host's name, because NBSTAT to the own IP gets no reply
    /// (measured in M1). Empty if unknown.
    fn computer_name(&self) -> String;

    /// Queues one command; never blocks for long.
    fn submit(&self, cmd: Cmd);

    /// The next reply, waiting until `deadline_us` at most. `None` when the
    /// deadline passed (or [`Backend::wake`] was called) first. The
    /// simulator jumps its virtual clock instead of waiting.
    fn next(&self, deadline_us: u64) -> Option<Reply>;

    /// Makes a blocked [`Backend::next`] return early (used by
    /// cancellation). A no-op where `next` never blocks.
    fn wake(&self) {}
}

/// One request to the network. Every IP in here is a scan target (or, for
/// [`Cmd::Ptr`], the DNS servers); the pipeline never builds a command for
/// an excluded host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cmd {
    /// Sent once before anything else of a scan: the interface the scan
    /// uses. A backend may (re)create its workers for it (the ICMP source
    /// address, `IP_MULTICAST_IF` of the UDP sockets).
    Begin {
        /// The adapter's interface index (0 = none chosen).
        if_index: u32,
        /// Send ICMP from this address (on-link scans); `None` lets
        /// Windows pick by route.
        source: Option<Ipv4Addr>,
        /// The multicast interface address for SSDP / mDNS, if any.
        multicast_if: Option<Ipv4Addr>,
    },
    /// An ICMP echo; answered by [`Reply::Echo`].
    Ping {
        /// Target.
        ip: Ipv4Addr,
        /// The echo timeout.
        timeout_ms: u32,
        /// Returned in the reply.
        token: u64,
    },
    /// A neighbor table snapshot of one interface; answered by
    /// [`Reply::Neighbors`].
    Neighbors {
        /// The interface index.
        if_index: u32,
    },
    /// One UDP datagram from the ephemeral socket of `kind` (unicast to a
    /// host, or to the SSDP / mDNS multicast group). Replies come as
    /// [`Reply::Udp`].
    Udp {
        /// The socket (protocol) to send from.
        kind: UdpKind,
        /// Destination.
        to: SocketAddrV4,
        /// The datagram.
        payload: Vec<u8>,
    },
    /// A TCP connect probe; answered by [`Reply::Tcp`].
    Tcp {
        /// Target.
        ip: Ipv4Addr,
        /// Port.
        port: u16,
        /// Deadline of the connect, counted from the connect.
        timeout_ms: u32,
        /// Returned in the reply.
        token: u64,
    },
    /// A DNS PTR query for `ip` against `servers` only; answered by
    /// [`Reply::Ptr`]. No interface index: M1 measured that `DnsQueryEx`
    /// refuses one together with a server list.
    Ptr {
        /// The address to look up.
        ip: Ipv4Addr,
        /// The DNS servers to ask (1..=4, private or link-local unless the
        /// user allowed others).
        servers: Vec<Ipv4Addr>,
        /// The query's own deadline.
        timeout_ms: u32,
        /// Returned in the reply.
        token: u64,
    },
    /// One HTTP(S) GET (`tls` = WinHTTP); answered by [`Reply::Http`].
    Http {
        /// Target.
        ip: Ipv4Addr,
        /// Port.
        port: u16,
        /// HTTPS.
        tls: bool,
        /// The path, starting with `/` (validated by the backend).
        path: String,
        /// Connect timeout.
        connect_ms: u32,
        /// Hard deadline of the whole exchange.
        total_ms: u32,
        /// Most bytes read.
        cap: usize,
        /// Returned in the reply.
        token: u64,
    },
    /// Drop all queued and in-flight work (SPEC.md §2.5): ICMP queue, TCP
    /// probes, PTR queries, HTTP requests.
    CancelAll,
}

impl Cmd {
    /// The host this command sends packets to, if it is a unicast
    /// command. For [`Cmd::Ptr`] this is the address looked up (the
    /// packets go to the DNS servers, see [`Cmd::recipients`]).
    pub fn target(&self) -> Option<Ipv4Addr> {
        match self {
            Cmd::Ping { ip, .. } | Cmd::Tcp { ip, .. } | Cmd::Http { ip, .. } => Some(*ip),
            Cmd::Ptr { ip, .. } => Some(*ip),
            Cmd::Udp { to, .. } if !to.ip().is_multicast() => Some(*to.ip()),
            _ => None,
        }
    }

    /// Every address a packet of this command is sent to (multicast groups
    /// included, the neighbor table and `Begin` send nothing).
    pub fn recipients(&self) -> Vec<Ipv4Addr> {
        match self {
            Cmd::Ping { ip, .. } | Cmd::Tcp { ip, .. } | Cmd::Http { ip, .. } => vec![*ip],
            Cmd::Udp { to, .. } => vec![*to.ip()],
            Cmd::Ptr { servers, .. } => servers.clone(),
            Cmd::Begin { .. } | Cmd::Neighbors { .. } | Cmd::CancelAll => Vec::new(),
        }
    }
}

/// The result of an [`Cmd::Http`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpReply {
    /// Target.
    pub ip: Ipv4Addr,
    /// Port.
    pub port: u16,
    /// HTTPS.
    pub tls: bool,
    /// The command's token.
    pub token: u64,
    /// The raw response (status line, headers, empty line, body ≤ cap), or
    /// what went wrong.
    pub result: Result<Vec<u8>, io::ErrorKind>,
}

/// Everything that comes back from the backend.
#[derive(Clone, Debug, PartialEq)]
pub enum Reply {
    /// An echo result.
    Echo(EchoReply),
    /// A neighbor table snapshot (every row of the interface, see
    /// `lanring_win::neighbors`), or the error kind.
    Neighbors {
        /// The interface asked for.
        if_index: u32,
        /// The rows.
        rows: Result<Vec<Neighbor>, io::ErrorKind>,
    },
    /// A received datagram.
    Udp(UdpReply),
    /// A TCP probe result.
    Tcp(TcpResult),
    /// A PTR query result.
    Ptr(PtrResult),
    /// An HTTP result.
    Http(HttpReply),
    /// Something the backend wants the user to know
    /// ([`Note::IcmpUnavailable`], [`Note::RtoIoctlUnavailable`], …).
    Note(Note),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipients_and_targets() {
        let ip = Ipv4Addr::new(192, 168, 77, 5);
        let ping = Cmd::Ping {
            ip,
            timeout_ms: 1000,
            token: 1,
        };
        assert_eq!(ping.target(), Some(ip));
        assert_eq!(ping.recipients(), vec![ip]);
        let mcast = Cmd::Udp {
            kind: UdpKind::Ssdp,
            to: SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900),
            payload: Vec::new(),
        };
        assert_eq!(mcast.target(), None);
        let dns = Ipv4Addr::new(192, 168, 77, 1);
        let ptr = Cmd::Ptr {
            ip,
            servers: vec![dns],
            timeout_ms: 1500,
            token: 2,
        };
        assert_eq!(ptr.target(), Some(ip));
        assert_eq!(ptr.recipients(), vec![dns]);
        assert!(Cmd::CancelAll.recipients().is_empty());
    }

    #[test]
    fn object_safe() {
        fn takes(_: &dyn Backend) {}
        let _ = takes;
    }
}
