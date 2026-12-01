//! Winsock setup, socket creation and the socket options LanRing needs
//! (SPEC.md §1.2 `wsa`).
//!
//! * [`startup`] calls `WSAStartup(2.2)` once per process (a `OnceLock`);
//!   every constructor here calls it, so callers never have to. Winsock is
//!   never cleaned up (the process exit does that).
//! * Sockets come from `WSASocketW(.., WSA_FLAG_NO_HANDLE_INHERIT)` so a
//!   child process (a launched `ssh.exe`, `mstsc.exe`) never inherits one,
//!   and are wrapped in std types ([`std::net::UdpSocket`],
//!   [`std::net::TcpStream`]) so they are closed exactly once.
//! * Nothing here binds or listens: UDP sockets get their ephemeral port
//!   from the implicit bind of the first `sendto` (see
//!   `scripts/check-net-rules.sh` and the README's "Firewall" section).
//! * [`FdSet`] is a `select()` set of any capacity (256 by default),
//!   because Winsock's own `FD_SET` holds only 64 sockets.
//!
//! The option helpers take any `AsSocket` value (`AsFd` off Windows, where
//! they return [`io::ErrorKind::Unsupported`]).

use std::io;
use std::net::{SocketAddrV4, TcpStream, UdpSocket};
use std::sync::mpsc::{Sender, SyncSender, TrySendError};
use std::time::Duration;

/// "Anything that is a socket": `std::os::windows::io::AsSocket` on
/// Windows, `std::os::fd::AsFd` elsewhere (so signatures type-check on
/// every target).
#[cfg(not(windows))]
pub use std::os::fd::AsFd as AsSocket;
/// "Anything that is a socket": `std::os::windows::io::AsSocket` on
/// Windows, `std::os::fd::AsFd` elsewhere (so signatures type-check on
/// every target).
#[cfg(windows)]
pub use std::os::windows::io::AsSocket;

/// A raw socket value as stored in an [`FdSet`] (`SOCKET`, a `usize`, on
/// Windows; the file descriptor elsewhere).
pub type RawSock = usize;

/// The default capacity of an [`FdSet`] and the most sockets a
/// [`crate::tcp::TcpProber`] keeps in flight.
pub const FD_SET_CAPACITY: usize = 256;

/// `WSAECONNREFUSED`: the peer answered the SYN with a RST.
pub const WSAECONNREFUSED: i32 = 10061;
/// `WSAEHOSTUNREACH`: an ICMP host unreachable (or no route to the host).
pub const WSAEHOSTUNREACH: i32 = 10065;
/// `WSAENETUNREACH`: an ICMP network unreachable (or no route).
pub const WSAENETUNREACH: i32 = 10051;
/// `WSAEHOSTDOWN`: the host is known to be down (ARP failed).
pub const WSAEHOSTDOWN: i32 = 10064;
/// `WSAETIMEDOUT`: the stack gave up on the SYN retransmissions.
pub const WSAETIMEDOUT: i32 = 10060;
/// `WSAEWOULDBLOCK`: a non-blocking operation is in progress.
pub const WSAEWOULDBLOCK: i32 = 10035;
/// `WSAECONNRESET`: on UDP, an ICMP port unreachable for an earlier send.
pub const WSAECONNRESET: i32 = 10054;
/// `WSAEMSGSIZE`: on UDP, the datagram did not fit the buffer (and was
/// discarded).
pub const WSAEMSGSIZE: i32 = 10040;
/// `WSAENETRESET`: on UDP, an ICMP TTL expired for an earlier send.
pub const WSAENETRESET: i32 = 10052;

/// The `ERROR_NOT_SUPPORTED`-style error every function returns off
/// Windows.
#[cfg(not(windows))]
pub(crate) fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "lanring-win: only supported on Windows",
    )
}

/// Where a worker thread delivers its results: a [`Sender`] (unbounded)
/// or a [`SyncSender`] (bounded; a full channel drops the item, which is
/// what the engine's inbound `sync_channel(4096)` wants for UDP floods).
///
/// `deliver` returns `false` once the receiving side is gone; the worker
/// then stops.
pub trait ReplySink<T>: Send + Sync + 'static {
    /// Hands one item to the receiver. `false` = the receiver hung up.
    fn deliver(&self, item: T) -> bool;
}

impl<T: Send + 'static> ReplySink<T> for Sender<T> {
    fn deliver(&self, item: T) -> bool {
        self.send(item).is_ok()
    }
}

impl<T: Send + 'static> ReplySink<T> for SyncSender<T> {
    fn deliver(&self, item: T) -> bool {
        !matches!(self.try_send(item), Err(TrySendError::Disconnected(_)))
    }
}

/// Initializes Winsock 2.2 once per process. Cheap after the first call;
/// returns the first call's error again if it failed.
pub fn startup() -> io::Result<()> {
    #[cfg(windows)]
    return imp::startup();
    #[cfg(not(windows))]
    Err(unsupported())
}

/// A new IPv4 UDP socket (`WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP,
/// .., WSA_FLAG_NO_HANDLE_INHERIT)`), blocking and **unbound**: the first
/// `send_to` binds it implicitly to `0.0.0.0:<ephemeral>`. Until then
/// `local_addr()` and `recv_from` fail with `WSAEINVAL`.
pub fn udp_socket() -> io::Result<UdpSocket> {
    #[cfg(windows)]
    return imp::udp_socket();
    #[cfg(not(windows))]
    Err(unsupported())
}

/// A new IPv4 TCP socket (`WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP,
/// .., WSA_FLAG_NO_HANDLE_INHERIT)`), blocking and **not yet connected**,
/// wrapped in a [`TcpStream`] for ownership. Use [`start_connect`] on it;
/// std's read/write only make sense once the connect completed.
pub fn tcp_socket() -> io::Result<TcpStream> {
    #[cfg(windows)]
    return imp::tcp_socket();
    #[cfg(not(windows))]
    Err(unsupported())
}

/// `ioctlsocket(FIONBIO)`: non-blocking (`true`) or blocking mode.
pub fn set_nonblocking(s: &impl AsSocket, on: bool) -> io::Result<()> {
    #[cfg(windows)]
    return imp::set_nonblocking(imp::raw(s), on);
    #[cfg(not(windows))]
    {
        let _ = (s, on);
        Err(unsupported())
    }
}

/// `SO_LINGER {l_onoff: 1, l_linger: 0}`: closing the socket aborts the
/// connection with a RST instead of a FIN, so probes leave no
/// `TIME_WAIT` entries behind.
pub fn set_linger_zero(s: &impl AsSocket) -> io::Result<()> {
    #[cfg(windows)]
    return imp::set_linger_zero(imp::raw(s));
    #[cfg(not(windows))]
    {
        let _ = s;
        Err(unsupported())
    }
}

/// `SO_BROADCAST`: allows sending to broadcast addresses (Wake-on-LAN).
pub fn set_broadcast(s: &impl AsSocket, on: bool) -> io::Result<()> {
    #[cfg(windows)]
    return imp::set_dword(imp::raw(s), imp::SOL_SOCKET, imp::SO_BROADCAST, on as u32);
    #[cfg(not(windows))]
    {
        let _ = (s, on);
        Err(unsupported())
    }
}

/// `IP_MULTICAST_IF`: multicast datagrams leave through the interface
/// that owns `ifaddr` (instead of the one with the default route, which
/// may be a VPN or a Hyper-V switch).
pub fn set_multicast_if(s: &impl AsSocket, ifaddr: std::net::Ipv4Addr) -> io::Result<()> {
    #[cfg(windows)]
    return imp::set_dword(
        imp::raw(s),
        imp::IPPROTO_IP,
        imp::IP_MULTICAST_IF,
        // The option takes an IN_ADDR, i.e. the address in network order.
        u32::from_ne_bytes(ifaddr.octets()),
    );
    #[cfg(not(windows))]
    {
        let _ = (s, ifaddr);
        Err(unsupported())
    }
}

/// `IP_MULTICAST_TTL` (Windows default: 1, i.e. never routed).
pub fn set_multicast_ttl(s: &impl AsSocket, ttl: u8) -> io::Result<()> {
    #[cfg(windows)]
    return imp::set_dword(
        imp::raw(s),
        imp::IPPROTO_IP,
        imp::IP_MULTICAST_TTL,
        u32::from(ttl),
    );
    #[cfg(not(windows))]
    {
        let _ = (s, ttl);
        Err(unsupported())
    }
}

/// `TCP_FAIL_CONNECT_ON_ICMP_ERROR` (Windows 10 1903+): a pending connect
/// fails at the first ICMP unreachable instead of retrying the SYN.
pub fn set_fail_connect_on_icmp(s: &impl AsSocket, on: bool) -> io::Result<()> {
    #[cfg(windows)]
    return imp::set_dword(
        imp::raw(s),
        imp::IPPROTO_TCP,
        imp::TCP_FAIL_CONNECT_ON_ICMP_ERROR,
        on as u32,
    );
    #[cfg(not(windows))]
    {
        let _ = (s, on);
        Err(unsupported())
    }
}

/// `TCP_MAXRTMS`: the maximum retransmission time in milliseconds (the
/// fallback when [`set_tcp_initial_rto`] is unavailable).
pub fn set_tcp_max_rt_ms(s: &impl AsSocket, ms: u32) -> io::Result<()> {
    #[cfg(windows)]
    return imp::set_dword(imp::raw(s), imp::IPPROTO_TCP, imp::TCP_MAXRTMS, ms);
    #[cfg(not(windows))]
    {
        let _ = (s, ms);
        Err(unsupported())
    }
}

/// `SIO_UDP_CONNRESET`: `false` stops an ICMP port unreachable (the answer
/// to a datagram sent to a closed port) from failing the next `recvfrom`
/// with `WSAECONNRESET`.
pub fn set_udp_connreset(s: &impl AsSocket, on: bool) -> io::Result<()> {
    #[cfg(windows)]
    return imp::set_udp_connreset(imp::raw(s), on);
    #[cfg(not(windows))]
    {
        let _ = (s, on);
        Err(unsupported())
    }
}

/// `TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS` as the `UCHAR` the ioctl
/// takes (`(UCHAR)-2`; windows-sys types the constant as `u16`).
pub const TCP_NO_SYN_RETRANSMISSIONS: u8 = 0xFE;

/// `TCP_INITIAL_RTO_UNSPECIFIED_RTT` (`(USHORT)-1`): keep the system's
/// initial RTT and change only the SYN retransmission count.
pub const TCP_UNSPECIFIED_RTT: u16 = 0xFFFF;

/// `WSAIoctl(SIO_TCP_INITIAL_RTO, TCP_INITIAL_RTO_PARAMETERS { Rtt: rtt,
/// MaxSynRetransmissions: max_syn })` on an unconnected TCP socket. With
/// [`TCP_NO_SYN_RETRANSMISSIONS`] a connect to a closed port fails at the
/// first RST instead of after Windows' SYN retries (~2 s).
pub fn set_tcp_initial_rto(s: &impl AsSocket, rtt: u16, max_syn: u8) -> io::Result<()> {
    #[cfg(windows)]
    return imp::set_tcp_initial_rto(imp::raw(s), rtt, max_syn);
    #[cfg(not(windows))]
    {
        let _ = (s, rtt, max_syn);
        Err(unsupported())
    }
}

/// Reads and clears `SO_ERROR`: 0, or the WSA error of a failed
/// non-blocking connect.
pub fn so_error(s: &impl AsSocket) -> io::Result<i32> {
    #[cfg(windows)]
    return imp::so_error(imp::raw(s));
    #[cfg(not(windows))]
    {
        let _ = s;
        Err(unsupported())
    }
}

/// Starts `connect()` to `to`. On a non-blocking socket returns
/// `Ok(false)` while the connect is in progress (`WSAEWOULDBLOCK`) and
/// `Ok(true)` when it completed at once; any other failure is the error.
pub fn start_connect(s: &impl AsSocket, to: SocketAddrV4) -> io::Result<bool> {
    #[cfg(windows)]
    return imp::start_connect(imp::raw(s), to);
    #[cfg(not(windows))]
    {
        let _ = (s, to);
        Err(unsupported())
    }
}

/// `select()` over up to three [`FdSet`]s. On return each set holds only
/// its ready sockets (Winsock rewrites them in place). Returns the number
/// of ready sockets, 0 on timeout. When every given set is empty (which
/// Winsock refuses with `WSAEINVAL`) it just sleeps for `timeout` and
/// returns 0.
pub fn select<const N: usize>(
    read: Option<&mut FdSet<N>>,
    write: Option<&mut FdSet<N>>,
    except: Option<&mut FdSet<N>>,
    timeout: Duration,
) -> io::Result<usize> {
    let empty = [&read, &write, &except]
        .iter()
        .all(|s| s.as_ref().is_none_or(|s| s.is_empty()));
    if empty {
        std::thread::sleep(timeout);
        return Ok(0);
    }
    #[cfg(windows)]
    return imp::select(read, write, except, timeout);
    #[cfg(not(windows))]
    Err(unsupported())
}

/// A `select()` socket set with room for `N` sockets.
///
/// Winsock's `FD_SET` is `{ u_int fd_count; SOCKET fd_array[FD_SETSIZE]; }`
/// with `FD_SETSIZE = 64`, but `select()` itself reads exactly `fd_count`
/// entries of `fd_array` and writes at most that many back (a documented
/// property: programs may `#define FD_SETSIZE` larger before including
/// winsock2.h). This struct has the same `#[repr(C)]` prefix (a `u32`,
/// padding to `SOCKET` alignment, then the array), so a pointer to it may
/// be passed as `*mut FD_SET` as long as `fd_count <= N`, which
/// [`FdSet::insert`] guarantees.
#[repr(C)]
#[derive(Clone)]
pub struct FdSet<const N: usize = FD_SET_CAPACITY> {
    fd_count: u32,
    fd_array: [RawSock; N],
}

impl<const N: usize> Default for FdSet<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> std::fmt::Debug for FdSet<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<const N: usize> FdSet<N> {
    /// An empty set.
    pub fn new() -> Self {
        Self {
            fd_count: 0,
            fd_array: [0; N],
        }
    }

    /// How many sockets the set holds.
    pub fn len(&self) -> usize {
        self.fd_count as usize
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.fd_count == 0
    }

    /// The set's capacity, `N`.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Removes every socket.
    pub fn clear(&mut self) {
        self.fd_count = 0;
    }

    /// Adds `s`; `false` if the set is full. Adding a socket twice keeps
    /// one entry.
    pub fn insert(&mut self, s: &impl AsSocket) -> bool {
        self.insert_raw(raw_sock(s))
    }

    /// Adds a raw socket value; `false` if the set is full. Passing a
    /// value that is not a socket is harmless (select fails with
    /// `WSAENOTSOCK`).
    pub fn insert_raw(&mut self, s: RawSock) -> bool {
        if self.contains_raw(s) {
            return true;
        }
        match self.fd_array.get_mut(self.fd_count as usize) {
            Some(slot) => {
                *slot = s;
                self.fd_count += 1;
                true
            }
            None => false,
        }
    }

    /// Whether `s` is in the set (after [`select`]: whether it is ready).
    pub fn contains(&self, s: &impl AsSocket) -> bool {
        self.contains_raw(raw_sock(s))
    }

    /// Whether the raw socket value `s` is in the set.
    pub fn contains_raw(&self, s: RawSock) -> bool {
        self.iter().any(|x| x == s)
    }

    /// The sockets in the set.
    pub fn iter(&self) -> impl Iterator<Item = RawSock> + '_ {
        self.fd_array.iter().take(self.len()).copied()
    }

    /// The set as Winsock's `FD_SET` pointer (see the type docs for why
    /// the cast is sound).
    #[cfg(windows)]
    pub(crate) fn as_fd_set(&mut self) -> *mut windows_sys::Win32::Networking::WinSock::FD_SET {
        debug_assert!(self.len() <= N);
        (self as *mut Self).cast()
    }
}

/// The raw value of a socket (`SOCKET` on Windows, the fd elsewhere).
pub fn raw_sock(s: &impl AsSocket) -> RawSock {
    #[cfg(windows)]
    return imp::raw(s);
    #[cfg(not(windows))]
    {
        use std::os::fd::AsRawFd;
        s.as_fd().as_raw_fd() as RawSock
    }
}

#[cfg(windows)]
pub(crate) use imp::sockaddr_in;

#[cfg(windows)]
mod imp {
    use std::io;
    use std::mem::size_of;
    use std::net::{SocketAddrV4, TcpStream, UdpSocket};
    use std::os::windows::io::{AsRawSocket, AsSocket, FromRawSocket, RawSocket};
    use std::ptr;
    use std::sync::OnceLock;
    use std::time::Duration;

    use windows_sys::Win32::Networking::WinSock as ws;
    pub(super) use ws::{
        IP_MULTICAST_IF, IP_MULTICAST_TTL, IPPROTO_IP, IPPROTO_TCP, SO_BROADCAST, SOL_SOCKET,
        TCP_FAIL_CONNECT_ON_ICMP_ERROR, TCP_MAXRTMS,
    };

    use super::FdSet;

    /// The raw `SOCKET` of anything that is a socket.
    pub(super) fn raw(s: &impl AsSocket) -> ws::SOCKET {
        s.as_socket().as_raw_socket() as ws::SOCKET
    }

    /// The calling thread's last Winsock error.
    fn last_error() -> io::Error {
        // SAFETY: WSAGetLastError only reads thread-local state.
        io::Error::from_raw_os_error(unsafe { ws::WSAGetLastError() })
    }

    /// Maps a Winsock return value (`SOCKET_ERROR` = failure) to a result.
    fn check(rc: i32) -> io::Result<()> {
        if rc == ws::SOCKET_ERROR {
            Err(last_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn startup() -> io::Result<()> {
        static INIT: OnceLock<i32> = OnceLock::new();
        let code = *INIT.get_or_init(|| {
            let mut data = ws::WSADATA::default();
            // SAFETY: `data` is a valid, writable WSADATA. Winsock keeps a
            // per-process reference count; this reference is never
            // released (WSACleanup), which is what a process-wide
            // OnceLock means.
            unsafe { ws::WSAStartup(0x0202, &mut data) }
        });
        if code == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(code))
        }
    }

    /// `WSASocketW` with `WSA_FLAG_NO_HANDLE_INHERIT`.
    fn new_socket(ty: i32, proto: i32) -> io::Result<RawSocket> {
        startup()?;
        // SAFETY: plain value arguments; a null protocol info is allowed.
        let s = unsafe {
            ws::WSASocketW(
                ws::AF_INET as i32,
                ty,
                proto,
                ptr::null(),
                0,
                ws::WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        if s == ws::INVALID_SOCKET {
            Err(last_error())
        } else {
            Ok(s as RawSocket)
        }
    }

    pub(super) fn udp_socket() -> io::Result<UdpSocket> {
        let s = new_socket(ws::SOCK_DGRAM, ws::IPPROTO_UDP)?;
        // SAFETY: `s` is a fresh socket owned by nobody else.
        Ok(unsafe { UdpSocket::from_raw_socket(s) })
    }

    pub(super) fn tcp_socket() -> io::Result<TcpStream> {
        let s = new_socket(ws::SOCK_STREAM, ws::IPPROTO_TCP)?;
        // SAFETY: `s` is a fresh socket owned by nobody else.
        Ok(unsafe { TcpStream::from_raw_socket(s) })
    }

    pub(super) fn set_nonblocking(s: ws::SOCKET, on: bool) -> io::Result<()> {
        let mut arg = on as u32;
        // SAFETY: `arg` is a valid u_long for FIONBIO.
        check(unsafe { ws::ioctlsocket(s, ws::FIONBIO, &mut arg) })
    }

    /// `setsockopt` with a plain-value option.
    fn set_opt<T: Copy>(s: ws::SOCKET, level: i32, name: i32, val: &T) -> io::Result<()> {
        // SAFETY: `val` points to `size_of::<T>()` readable bytes for the
        // duration of the call.
        check(unsafe {
            ws::setsockopt(
                s,
                level,
                name,
                (val as *const T).cast(),
                size_of::<T>() as i32,
            )
        })
    }

    pub(super) fn set_dword(s: ws::SOCKET, level: i32, name: i32, val: u32) -> io::Result<()> {
        set_opt(s, level, name, &val)
    }

    pub(super) fn set_linger_zero(s: ws::SOCKET) -> io::Result<()> {
        let l = ws::LINGER {
            l_onoff: 1,
            l_linger: 0,
        };
        set_opt(s, ws::SOL_SOCKET, ws::SO_LINGER, &l)
    }

    /// `WSAIoctl` with an input buffer and no output.
    fn ioctl_in<T: Copy>(s: ws::SOCKET, code: u32, val: &T) -> io::Result<()> {
        let mut returned = 0u32;
        // SAFETY: the input buffer is `size_of::<T>()` readable bytes, no
        // output buffer, a valid `returned`, no overlapped I/O (the call
        // is synchronous).
        check(unsafe {
            ws::WSAIoctl(
                s,
                code,
                (val as *const T).cast(),
                size_of::<T>() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
                None,
            )
        })
    }

    pub(super) fn set_udp_connreset(s: ws::SOCKET, on: bool) -> io::Result<()> {
        let v: i32 = on as i32; // a BOOL
        ioctl_in(s, ws::SIO_UDP_CONNRESET, &v)
    }

    pub(super) fn set_tcp_initial_rto(s: ws::SOCKET, rtt: u16, max_syn: u8) -> io::Result<()> {
        let p = ws::TCP_INITIAL_RTO_PARAMETERS {
            Rtt: rtt,
            MaxSynRetransmissions: max_syn,
        };
        ioctl_in(s, ws::SIO_TCP_INITIAL_RTO, &p)
    }

    pub(super) fn so_error(s: ws::SOCKET) -> io::Result<i32> {
        let mut v: i32 = 0;
        let mut len = size_of::<i32>() as i32;
        // SAFETY: `v` is a writable i32 and `len` its size.
        check(unsafe {
            ws::getsockopt(
                s,
                ws::SOL_SOCKET,
                ws::SO_ERROR,
                (&mut v as *mut i32).cast(),
                &mut len,
            )
        })?;
        Ok(v)
    }

    /// A `SOCKADDR_IN` for `a`.
    pub(crate) fn sockaddr_in(a: SocketAddrV4) -> ws::SOCKADDR_IN {
        let mut sa = ws::SOCKADDR_IN {
            sin_family: ws::AF_INET,
            sin_port: a.port().to_be(),
            ..Default::default()
        };
        sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(a.ip().octets());
        sa
    }

    pub(super) fn start_connect(s: ws::SOCKET, to: SocketAddrV4) -> io::Result<bool> {
        let sa = sockaddr_in(to);
        // SAFETY: `sa` is a valid SOCKADDR_IN of the given length.
        let rc = unsafe {
            ws::connect(
                s,
                (&sa as *const ws::SOCKADDR_IN).cast(),
                size_of::<ws::SOCKADDR_IN>() as i32,
            )
        };
        if rc == 0 {
            return Ok(true);
        }
        let e = last_error();
        if e.raw_os_error() == Some(super::WSAEWOULDBLOCK) {
            Ok(false)
        } else {
            Err(e)
        }
    }

    pub(super) fn select<const N: usize>(
        read: Option<&mut FdSet<N>>,
        write: Option<&mut FdSet<N>>,
        except: Option<&mut FdSet<N>>,
        timeout: Duration,
    ) -> io::Result<usize> {
        let tv = ws::TIMEVAL {
            tv_sec: timeout.as_secs().min(i32::MAX as u64) as i32,
            tv_usec: timeout.subsec_micros() as i32,
        };
        let r = read.map_or(ptr::null_mut(), |s| s.as_fd_set());
        let w = write.map_or(ptr::null_mut(), |s| s.as_fd_set());
        let e = except.map_or(ptr::null_mut(), |s| s.as_fd_set());
        // SAFETY: each non-null pointer is an FdSet with fd_count <= N
        // entries (FdSet's invariant), which is all Winsock reads or
        // writes (see the FdSet docs); `tv` is a valid TIMEVAL. nfds is
        // ignored on Windows.
        let n = unsafe { ws::select(0, r, w, e, &tv) };
        if n == ws::SOCKET_ERROR {
            Err(last_error())
        } else {
            Ok(n.max(0) as usize)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fd_set_insert_contains_and_capacity() {
        let mut s = FdSet::<4>::new();
        assert!(s.is_empty());
        assert_eq!(s.capacity(), 4);
        for v in [10, 20, 30, 40] {
            assert!(s.insert_raw(v));
        }
        assert!(s.insert_raw(20), "a duplicate keeps one entry");
        assert_eq!(s.len(), 4);
        assert!(!s.insert_raw(50), "full");
        assert!(s.contains_raw(30));
        assert!(!s.contains_raw(50));
        assert_eq!(s.iter().collect::<Vec<_>>(), vec![10, 20, 30, 40]);
        s.clear();
        assert!(s.is_empty());
        assert!(!s.contains_raw(10));
    }

    #[test]
    fn fd_set_layout_matches_winsock_prefix() {
        // { u32, padding, [usize; N] }: the array starts at the alignment
        // of a SOCKET, as in winsock2.h.
        let s = FdSet::<256>::new();
        let base = &s as *const _ as usize;
        let arr = s.fd_array.as_ptr() as usize;
        assert_eq!(arr - base, std::mem::align_of::<usize>().max(4));
        assert_eq!(
            std::mem::size_of::<FdSet<256>>(),
            std::mem::align_of::<usize>().max(4) + 256 * std::mem::size_of::<usize>()
        );
    }

    #[test]
    fn sinks_report_disconnect() {
        let (tx, rx) = std::sync::mpsc::channel::<u8>();
        assert!(tx.deliver(1));
        drop(rx);
        assert!(!tx.deliver(2));
        let (tx, rx) = std::sync::mpsc::sync_channel::<u8>(1);
        assert!(tx.deliver(1));
        assert!(
            tx.deliver(2),
            "a full bounded channel drops, it does not hang up"
        );
        assert_eq!(rx.try_recv(), Ok(1));
        drop(rx);
        assert!(!tx.deliver(3));
    }

    #[cfg(not(windows))]
    #[test]
    fn off_windows_everything_is_unsupported() {
        assert_eq!(startup().unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(udp_socket().unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(tcp_socket().unwrap_err().kind(), io::ErrorKind::Unsupported);
        // Empty sets never reach Winsock.
        let n = select::<4>(None, None, None, Duration::from_millis(1)).unwrap();
        assert_eq!(n, 0);
    }
}
