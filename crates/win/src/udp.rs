//! UDP from ephemeral ports with one receive thread (SPEC.md §1.2 `udp`).
//!
//! [`UdpEndpoint`] owns one IPv4 UDP socket per protocol kind
//! ([`UdpKind`]). The sockets are never bound explicitly: the first
//! `sendto` binds each one implicitly to `0.0.0.0:<ephemeral>`, the
//! variant least likely to raise a Windows Firewall prompt or rule (see
//! the README). Replies, unicast answers to multicast queries included,
//! arrive on that ephemeral port.
//!
//! A single receive thread `select`s over the sockets that have sent at
//! least once (an unbound socket cannot be selected for reading) with a
//! short timeout, reads with a 9000-byte buffer (larger datagrams are
//! dropped: Winsock discards them with `WSAEMSGSIZE`) and delivers
//! [`UdpReply`] values to a [`ReplySink`]. ICMP port unreachables do not
//! disturb the socket (`SIO_UDP_CONNRESET` off). Dropping the endpoint
//! stops and joins the thread and closes the sockets.
//!
//! Packet contents are the caller's business (`lanring-core::proto`).

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::wsa::ReplySink;

/// The receive buffer size and the largest datagram delivered.
pub const MAX_DATAGRAM: usize = 9000;

/// Which protocol a socket of a [`UdpEndpoint`] serves; replies carry the
/// kind of the socket they arrived on. The kinds have no behavior of
/// their own beyond the multicast TTL noted per variant (Windows'
/// default of 1 otherwise).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum UdpKind {
    /// NetBIOS name service: NBSTAT to `ip:137`.
    Nbns,
    /// Multicast DNS: queries to `224.0.0.251:5353` or unicast `ip:5353`.
    /// Multicast TTL 255 (RFC 6762 §11; 224.0.0.0/24 is never routed).
    Mdns,
    /// SSDP: M-SEARCH to `239.255.255.250:1900` or unicast `ip:1900`.
    /// Multicast TTL 2 (UPnP Device Architecture 1.0 default).
    Ssdp,
    /// WS-Discovery: Probe to `239.255.255.250:3702`.
    Wsd,
    /// Anything else, told apart by the caller's tag.
    Other(u8),
}

impl UdpKind {
    /// The multicast TTL this kind's socket uses, if not the default 1.
    pub fn multicast_ttl(self) -> Option<u8> {
        match self {
            UdpKind::Mdns => Some(255),
            UdpKind::Ssdp => Some(2),
            _ => None,
        }
    }
}

/// One received datagram.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpReply {
    /// The sender (IPv4 only; anything else is dropped).
    pub from: SocketAddrV4,
    /// The kind of the socket the datagram arrived on.
    pub kind: UdpKind,
    /// The payload (at most [`MAX_DATAGRAM`] bytes).
    pub bytes: Vec<u8>,
}

/// One unbound UDP socket per [`UdpKind`] and a receive thread. See the
/// module docs.
pub struct UdpEndpoint {
    #[cfg(windows)]
    inner: std::sync::Arc<imp::Inner>,
    #[cfg(windows)]
    thread: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for UdpEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpEndpoint").finish_non_exhaustive()
    }
}

impl UdpEndpoint {
    /// Creates one socket per distinct kind in `kinds` (non-blocking,
    /// `SIO_UDP_CONNRESET` off, `IP_MULTICAST_IF = multicast_if` when
    /// given, the kind's multicast TTL) and starts the receive thread,
    /// which delivers into `replies` until the endpoint is dropped or the
    /// receiver hangs up. `InvalidInput` for no kinds or more than
    /// [`crate::wsa::FD_SET_CAPACITY`] distinct ones.
    pub fn new(
        kinds: &[UdpKind],
        multicast_if: Option<Ipv4Addr>,
        replies: impl ReplySink<UdpReply>,
    ) -> io::Result<Self> {
        if kinds.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UdpEndpoint needs at least one kind",
            ));
        }
        #[cfg(windows)]
        return imp::new(kinds, multicast_if, Box::new(replies));
        #[cfg(not(windows))]
        {
            let _ = (multicast_if, replies);
            Err(crate::wsa::unsupported())
        }
    }

    /// Sends one datagram from the socket of `kind` (the first send binds
    /// it to an ephemeral port). Fails with `InvalidInput` for a kind the
    /// endpoint was not created with, and with the Winsock error
    /// otherwise (`WouldBlock` when the send buffer is full).
    pub fn send(&self, kind: UdpKind, to: SocketAddrV4, payload: &[u8]) -> io::Result<()> {
        #[cfg(windows)]
        return self.inner.send(kind, to, payload);
        #[cfg(not(windows))]
        {
            let _ = (kind, to, payload);
            Err(crate::wsa::unsupported())
        }
    }

    /// The local address of `kind`'s socket once it has sent something
    /// (`0.0.0.0:<ephemeral>`), for diagnostics and tests.
    pub fn local_addr(&self, kind: UdpKind) -> Option<SocketAddrV4> {
        #[cfg(windows)]
        return self.inner.local_addr(kind);
        #[cfg(not(windows))]
        {
            let _ = kind;
            None
        }
    }

    /// How many datagrams were dropped so far: larger than
    /// [`MAX_DATAGRAM`] or not from an IPv4 address.
    pub fn dropped(&self) -> u64 {
        #[cfg(windows)]
        return self.inner.dropped();
        #[cfg(not(windows))]
        0
    }
}

impl Drop for UdpEndpoint {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            self.inner.stop();
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::thread::Thread;
    use std::time::{Duration, Instant};

    use super::{MAX_DATAGRAM, UdpEndpoint, UdpKind, UdpReply};
    use crate::wsa::{self, FdSet, ReplySink};

    /// How long one `select` waits; bounds the stop latency and how late
    /// a socket's first send is noticed (its first replies wait at most
    /// this long; a reply on a socket already in the set wakes `select`
    /// at once).
    const SELECT_TIMEOUT: Duration = Duration::from_millis(20);
    /// The `select` timeout once nothing has arrived for [`QUIET_AFTER`]
    /// (M4: the window at rest should cost no CPU; 50 wake-ups a second
    /// became 10).
    const QUIET_SELECT_TIMEOUT: Duration = Duration::from_millis(100);
    /// Silence after which [`QUIET_SELECT_TIMEOUT`] applies.
    const QUIET_AFTER: Duration = Duration::from_secs(2);
    /// The longest pause while no socket has sent yet (nothing to
    /// `select` on); the first send unparks the thread at once.
    const IDLE_PARK: Duration = Duration::from_millis(500);
    /// Datagrams read from one socket before looking at the others again.
    const DRAIN_BURST: usize = 256;

    struct Slot {
        kind: UdpKind,
        sock: UdpSocket,
        /// Set after the first successful send (the implicit bind).
        sent: AtomicBool,
    }

    pub(super) struct Inner {
        slots: Vec<Slot>,
        stop: AtomicBool,
        dropped: AtomicU64,
        /// The receive thread, unparked by a socket's first send and by
        /// `stop`.
        worker: OnceLock<Thread>,
    }

    pub(super) fn new(
        kinds: &[UdpKind],
        multicast_if: Option<Ipv4Addr>,
        sink: Box<dyn ReplySink<UdpReply>>,
    ) -> io::Result<UdpEndpoint> {
        let mut uniq: Vec<UdpKind> = kinds.to_vec();
        uniq.sort();
        uniq.dedup();
        if uniq.len() > wsa::FD_SET_CAPACITY {
            // More sockets than one select set holds: the extra ones
            // would never be read.
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UdpEndpoint: too many kinds",
            ));
        }
        let mut slots = Vec::with_capacity(uniq.len());
        for kind in uniq {
            let sock = wsa::udp_socket()?;
            wsa::set_nonblocking(&sock, true)?;
            wsa::set_udp_connreset(&sock, false)?;
            if let Some(ifaddr) = multicast_if {
                wsa::set_multicast_if(&sock, ifaddr)?;
            }
            if let Some(ttl) = kind.multicast_ttl() {
                wsa::set_multicast_ttl(&sock, ttl)?;
            }
            slots.push(Slot {
                kind,
                sock,
                sent: AtomicBool::new(false),
            });
        }
        let inner = Arc::new(Inner {
            slots,
            stop: AtomicBool::new(false),
            dropped: AtomicU64::new(0),
            worker: OnceLock::new(),
        });
        let worker = inner.clone();
        let thread = std::thread::Builder::new()
            .name("lanring-udp".into())
            .spawn(move || worker.run(sink.as_ref()))?;
        let _ = inner.worker.set(thread.thread().clone());
        Ok(UdpEndpoint {
            inner,
            thread: Some(thread),
        })
    }

    impl Inner {
        fn slot(&self, kind: UdpKind) -> Option<&Slot> {
            self.slots.iter().find(|s| s.kind == kind)
        }

        pub(super) fn send(
            &self,
            kind: UdpKind,
            to: SocketAddrV4,
            payload: &[u8],
        ) -> io::Result<()> {
            let slot = self.slot(kind).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("UdpEndpoint has no socket for {kind:?}"),
                )
            })?;
            let n = slot.sock.send_to(payload, to)?;
            if !slot.sent.swap(true, Ordering::AcqRel) {
                // The socket is bound now: the receive thread may be
                // parked with nothing to select on.
                self.wake();
            }
            if n == payload.len() {
                Ok(())
            } else {
                Err(io::Error::new(io::ErrorKind::WriteZero, "short UDP send"))
            }
        }

        pub(super) fn local_addr(&self, kind: UdpKind) -> Option<SocketAddrV4> {
            let slot = self.slot(kind)?;
            if !slot.sent.load(Ordering::Acquire) {
                return None;
            }
            match slot.sock.local_addr() {
                Ok(SocketAddr::V4(a)) => Some(a),
                _ => None,
            }
        }

        pub(super) fn dropped(&self) -> u64 {
            self.dropped.load(Ordering::Relaxed)
        }

        pub(super) fn stop(&self) {
            self.stop.store(true, Ordering::Release);
            self.wake();
        }

        fn wake(&self) {
            if let Some(t) = self.worker.get() {
                t.unpark();
            }
        }

        fn run(&self, sink: &dyn ReplySink<UdpReply>) {
            let mut buf = vec![0u8; MAX_DATAGRAM];
            // Last datagram, or last change of the socket set.
            let mut last_activity = Instant::now();
            let mut members = 0usize;
            while !self.stop.load(Ordering::Acquire) {
                let mut set = FdSet::<{ wsa::FD_SET_CAPACITY }>::new();
                for s in &self.slots {
                    if s.sent.load(Ordering::Acquire) {
                        set.insert(&s.sock);
                    }
                }
                if set.is_empty() {
                    // Woken early by the first send (or by stop).
                    std::thread::park_timeout(IDLE_PARK);
                    continue;
                }
                if set.len() != members {
                    members = set.len();
                    last_activity = Instant::now();
                }
                let timeout = if last_activity.elapsed() >= QUIET_AFTER {
                    QUIET_SELECT_TIMEOUT
                } else {
                    SELECT_TIMEOUT
                };
                match wsa::select(Some(&mut set), None, None, timeout) {
                    Ok(0) => continue,
                    Ok(_) => last_activity = Instant::now(),
                    Err(_) => {
                        // A socket closed under us cannot happen (we own
                        // them); anything else is transient. Back off.
                        std::thread::sleep(SELECT_TIMEOUT);
                        continue;
                    }
                }
                for s in &self.slots {
                    if set.contains(&s.sock) && !self.drain(s, &mut buf, sink) {
                        return;
                    }
                }
            }
        }

        /// Reads what is queued on one socket. `false` = the receiver is
        /// gone, stop the thread.
        fn drain(&self, s: &Slot, buf: &mut [u8], sink: &dyn ReplySink<UdpReply>) -> bool {
            for _ in 0..DRAIN_BURST {
                match s.sock.recv_from(buf) {
                    Ok((n, SocketAddr::V4(from))) => {
                        let Some(bytes) = buf.get(..n) else {
                            self.dropped.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let reply = UdpReply {
                            from,
                            kind: s.kind,
                            bytes: bytes.to_vec(),
                        };
                        if !sink.deliver(reply) {
                            return false;
                        }
                    }
                    Ok((_, SocketAddr::V6(_))) => {
                        self.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => match e.raw_os_error() {
                        // Oversized datagram (already discarded by
                        // Winsock): count it and go on.
                        Some(wsa::WSAEMSGSIZE) => {
                            self.dropped.fetch_add(1, Ordering::Relaxed);
                        }
                        // ICMP errors for earlier sends (should be off
                        // via SIO_UDP_CONNRESET, but harmless).
                        Some(wsa::WSAECONNRESET) | Some(wsa::WSAENETRESET) => {}
                        _ => break,
                    },
                }
            }
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_order_and_ttl() {
        assert_eq!(UdpKind::Mdns.multicast_ttl(), Some(255));
        assert_eq!(UdpKind::Ssdp.multicast_ttl(), Some(2));
        assert_eq!(UdpKind::Nbns.multicast_ttl(), None);
        assert_eq!(UdpKind::Other(7).multicast_ttl(), None);
        assert_ne!(UdpKind::Other(1), UdpKind::Other(2));
    }

    #[test]
    fn empty_kinds_rejected() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let e = UdpEndpoint::new(&[], None, tx).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    #[cfg(not(windows))]
    #[test]
    fn off_windows_unsupported() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let e = UdpEndpoint::new(&[UdpKind::Nbns], None, tx).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
    }
}
