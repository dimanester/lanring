//! Asynchronous DNS PTR lookups against chosen servers (SPEC.md §1.2
//! `dns`).
//!
//! [`PtrResolver::query`] issues `DnsQueryEx` (request version 1) for
//! `d.c.b.a.in-addr.arpa` / `DNS_TYPE_PTR` with `DNS_QUERY_STANDARD |
//! DNS_QUERY_NO_MULTICAST | DNS_QUERY_BYPASS_CACHE`, `InterfaceIndex` =
//! the given adapter and `pDnsServerList` = exactly the given IPv4 servers
//! (the caller passes the adapter's private DNS servers only), with a
//! completion callback. Each query's `DNS_QUERY_RESULT` and
//! `DNS_QUERY_CANCEL` live in a reference-counted heap block; one
//! reference is handed to Windows as the query context and taken back in
//! the callback (or right away when `DnsQueryEx` completes
//! synchronously), so the memory stays valid for as long as Windows may
//! touch it, whatever the caller does. Records are freed with
//! `DnsFree(.., DnsFreeRecordList)`.
//!
//! A small timer thread enforces each query's own deadline: the result is
//! reported as `name: None, status: ERROR_TIMEOUT` and the query is
//! cancelled with `DnsCancelQuery`. Every query yields exactly one
//! [`PtrResult`] (also after [`PtrResolver::cancel_all`]); results that
//! arrive after the resolver was dropped are discarded.

use std::io;
use std::net::Ipv4Addr;

use crate::wsa::ReplySink;

/// The most DNS servers passed to one query.
pub const MAX_SERVERS: usize = 4;
/// The longest name reported (DNS names are ≤ 255 octets).
pub const MAX_NAME_CHARS: usize = 255;

/// `ERROR_TIMEOUT`: the resolver's own deadline passed.
pub const STATUS_TIMEOUT: i32 = 1460;
/// `ERROR_CANCELLED`: [`PtrResolver::cancel_all`] (or a drop) ended it.
pub const STATUS_CANCELLED: i32 = 1223;

/// The outcome of one PTR query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PtrResult {
    /// The address that was looked up.
    pub ip: Ipv4Addr,
    /// The caller's token from [`PtrResolver::query`].
    pub token: u64,
    /// The first PTR target, as Windows returns it (usually without the
    /// trailing dot), raw: sanitizing is the caller's job.
    pub name: Option<String>,
    /// 0 on success, else the DNS/Win32 status (`DNS_ERROR_RCODE_NAME_ERROR`
    /// = 9003 for NXDOMAIN, `DNS_INFO_NO_RECORDS` = 9501,
    /// [`STATUS_TIMEOUT`], [`STATUS_CANCELLED`], …).
    pub status: i32,
}

/// The reverse-lookup name of `ip`: `d.c.b.a.in-addr.arpa`.
pub fn ptr_name(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

/// Asynchronous PTR resolver. See the module docs.
pub struct PtrResolver {
    #[cfg(windows)]
    shared: std::sync::Arc<imp::Shared>,
    #[cfg(windows)]
    timer: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for PtrResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PtrResolver").finish_non_exhaustive()
    }
}

impl PtrResolver {
    /// Creates the resolver; results go to `results` (from Windows' DNS
    /// worker threads and the resolver's timer thread).
    pub fn new(results: impl ReplySink<PtrResult>) -> io::Result<Self> {
        #[cfg(windows)]
        return imp::new(Box::new(results));
        #[cfg(not(windows))]
        {
            let _ = results;
            Err(crate::wsa::unsupported())
        }
    }

    /// Starts a PTR query for `ip` against `servers` (1..=[`MAX_SERVERS`]
    /// IPv4 addresses, extra ones ignored) on interface `if_index` (0 =
    /// any), with its own deadline of `timeout_ms`. The result, also a
    /// synchronous one, arrives through the sink. Fails only for invalid
    /// input (no servers).
    pub fn query(
        &self,
        ip: Ipv4Addr,
        servers: &[Ipv4Addr],
        if_index: u32,
        timeout_ms: u32,
        token: u64,
    ) -> io::Result<()> {
        if servers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a PTR query needs at least one DNS server",
            ));
        }
        #[cfg(windows)]
        return self.shared.query(ip, servers, if_index, timeout_ms, token);
        #[cfg(not(windows))]
        {
            let _ = (ip, if_index, timeout_ms, token);
            Err(crate::wsa::unsupported())
        }
    }

    /// Reports every pending query as cancelled ([`STATUS_CANCELLED`])
    /// and cancels it with `DnsCancelQuery`.
    pub fn cancel_all(&self) {
        #[cfg(windows)]
        self.shared.cancel_all();
    }

    /// Whether `DnsQueryEx` refused an `InterfaceIndex` together with
    /// the explicit server list (`ERROR_INVALID_PARAMETER`); from then on
    /// queries go out without the index (the server list alone decides
    /// where they go).
    pub fn interface_index_refused(&self) -> bool {
        #[cfg(windows)]
        return self
            .shared
            .index_refused
            .load(std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(windows))]
        false
    }

    /// How many queries Windows has not completed yet (cancelled ones
    /// included until their callback ran).
    pub fn pending(&self) -> usize {
        #[cfg(windows)]
        return self.shared.pending();
        #[cfg(not(windows))]
        0
    }
}

impl Drop for PtrResolver {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            self.shared.stop();
            self.shared.cancel_all();
            if let Some(t) = self.timer.take() {
                let _ = t.join();
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::cell::UnsafeCell;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::io;
    use std::mem::size_of;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
    use std::thread::Thread;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::DNS_REQUEST_PENDING;
    use windows_sys::Win32::NetworkManagement::Dns as dns;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    use super::{
        MAX_NAME_CHARS, MAX_SERVERS, PtrResolver, PtrResult, STATUS_CANCELLED, STATUS_TIMEOUT,
    };
    use crate::wsa::ReplySink;

    /// `ERROR_INVALID_PARAMETER`.
    const ERROR_INVALID_PARAMETER: i32 = 87;
    /// How often the timer thread checks deadlines while queries are
    /// pending.
    const TICK: Duration = Duration::from_millis(25);
    /// The longest the timer thread sleeps while no query is pending (a
    /// new query and `stop` unpark it at once; M4: no wake-ups at rest).
    const IDLE_PARK: Duration = Duration::from_secs(1);
    /// The most records looked at in one answer.
    const MAX_RECORDS: usize = 64;

    /// `DNS_ADDR_ARRAY` with room for [`MAX_SERVERS`] entries: the header
    /// struct (which ends with `AddrArray[1]`) followed directly by the
    /// remaining entries. Both are byte-aligned (`packed(1)` in
    /// windows-sys), so there is no padding between them; `align(8)`
    /// keeps the DWORD fields naturally aligned for the DNS client.
    #[repr(C, align(8))]
    struct ServerList {
        head: dns::DNS_ADDR_ARRAY,
        more: [dns::DNS_ADDR; MAX_SERVERS - 1],
    }

    impl ServerList {
        fn new(servers: &[Ipv4Addr]) -> Self {
            let n = servers.len().min(MAX_SERVERS);
            let mut list = ServerList {
                head: dns::DNS_ADDR_ARRAY {
                    MaxCount: n as u32,
                    AddrCount: n as u32,
                    Family: AF_INET,
                    ..Default::default()
                },
                more: [dns::DNS_ADDR::default(); MAX_SERVERS - 1],
            };
            for (i, ip) in servers.iter().take(n).enumerate() {
                let entry = if i == 0 {
                    list.head.AddrArray.first_mut()
                } else {
                    list.more.get_mut(i - 1)
                };
                let Some(entry) = entry else { break };
                // Port 0 = the DNS port; DnsQueryEx refuses an explicit
                // port 53 with ERROR_INVALID_PARAMETER (measured).
                let sa = crate::wsa::sockaddr_in(SocketAddrV4::new(*ip, 0));
                let bytes = sockaddr_bytes(&sa);
                for (dst, src) in entry.MaxSa.iter_mut().zip(bytes.iter()) {
                    *dst = *src as i8;
                }
                // Data.DnsAddrUserDword[0] is SockaddrLength.
                entry.Data.DnsAddrUserDword =
                    [size_of::<SOCKADDR_IN>() as u32, 0, 0, 0, 0, 0, 0, 0];
            }
            list
        }
    }

    /// The bytes of a `SOCKADDR_IN`.
    fn sockaddr_bytes(sa: &SOCKADDR_IN) -> [u8; size_of::<SOCKADDR_IN>()] {
        let mut out = [0u8; size_of::<SOCKADDR_IN>()];
        // SAFETY: SOCKADDR_IN is plain old data of exactly this size.
        unsafe {
            std::ptr::copy_nonoverlapping(
                (sa as *const SOCKADDR_IN).cast::<u8>(),
                out.as_mut_ptr(),
                out.len(),
            );
        }
        out
    }

    /// One query in flight. Windows owns one `Arc` reference (the query
    /// context) until the completion callback ran.
    struct Pending {
        id: u64,
        ip: Ipv4Addr,
        token: u64,
        deadline: Instant,
        /// The PtrResult was delivered (exactly once).
        reported: AtomicBool,
        /// DnsQueryEx returned DNS_REQUEST_PENDING: `cancel` is filled in.
        started: AtomicBool,
        /// Windows completed the query (the callback ran).
        done: AtomicBool,
        shared: Weak<Shared>,
        name: Vec<u16>,
        servers: UnsafeCell<ServerList>,
        /// The request itself, kept with the rest so nothing `DnsQueryEx`
        /// was handed lives on a stack frame that returns while the query
        /// is pending (the docs do not say whether it is copied).
        request: UnsafeCell<dns::DNS_QUERY_REQUEST>,
        result: UnsafeCell<dns::DNS_QUERY_RESULT>,
        cancel: UnsafeCell<dns::DNS_QUERY_CANCEL>,
    }

    // SAFETY: the UnsafeCell fields are written only by `issue` before
    // DnsQueryEx (`request`) and by the DNS API (between DnsQueryEx and the
    // completion callback), and read only by the callback after the API is
    // done with them, i.e. never concurrently from Rust; DnsCancelQuery
    // only reads `cancel`, which
    // Windows filled in before DnsQueryEx returned. All other fields are
    // immutable or atomic.
    unsafe impl Send for Pending {}
    // SAFETY: see Send.
    unsafe impl Sync for Pending {}

    pub(super) struct Shared {
        pending: Mutex<HashMap<u64, Arc<Pending>>>,
        next_id: AtomicU64,
        stop: AtomicBool,
        /// DnsQueryEx refused `InterfaceIndex` with a server list once.
        pub(super) index_refused: AtomicBool,
        sink: Box<dyn ReplySink<PtrResult>>,
        /// The timer thread (unparked by a new query and by `stop`).
        timer: OnceLock<Thread>,
    }

    pub(super) fn new(sink: Box<dyn ReplySink<PtrResult>>) -> io::Result<PtrResolver> {
        let shared = Arc::new(Shared {
            pending: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            stop: AtomicBool::new(false),
            index_refused: AtomicBool::new(false),
            sink,
            timer: OnceLock::new(),
        });
        let weak = Arc::downgrade(&shared);
        let timer = std::thread::Builder::new()
            .name("lanring-dns".into())
            .spawn(move || timer_loop(weak))?;
        let _ = shared.timer.set(timer.thread().clone());
        Ok(PtrResolver {
            shared,
            timer: Some(timer),
        })
    }

    fn timer_loop(weak: Weak<Shared>) {
        loop {
            // Nothing pending: sleep until a query comes (or `stop`).
            let idle = match weak.upgrade() {
                Some(shared) => shared.lock().is_empty(),
                None => return,
            };
            if idle {
                std::thread::park_timeout(IDLE_PARK);
            } else {
                std::thread::sleep(TICK);
            }
            let Some(shared) = weak.upgrade() else { return };
            if shared.stop.load(Ordering::Acquire) {
                return;
            }
            let now = Instant::now();
            let overdue: Vec<Arc<Pending>> = shared
                .lock()
                .values()
                .filter(|p| now >= p.deadline && !p.reported.load(Ordering::Acquire))
                .cloned()
                .collect();
            for p in overdue {
                shared.report(&p, None, STATUS_TIMEOUT);
                cancel(&p);
            }
        }
    }

    /// `DnsCancelQuery` unless the query already completed. Called without
    /// the map lock: Windows may run the callback (which takes the lock)
    /// before DnsCancelQuery returns.
    fn cancel(p: &Pending) {
        // Not started yet (DnsQueryEx still running on another thread):
        // the handle is not filled in; the query then just runs to the
        // DNS client's own timeout, its result already reported.
        if !p.started.load(Ordering::Acquire) || p.done.load(Ordering::Acquire) {
            return;
        }
        // SAFETY: `cancel` was filled in by DnsQueryEx for a query that
        // returned DNS_REQUEST_PENDING (`started`, published with
        // Release after the call) and stays allocated (we hold an Arc).
        // If the query completes between the `done` check and this call,
        // the handle is stale; dnsapi is assumed to refuse it (not
        // documented, never observed; see the README's open issues). The
        // window is narrow: `done` is set first thing in the callback, so
        // it only opens when this thread is preempted between the check
        // and the call.
        unsafe {
            dns::DnsCancelQuery(p.cancel.get());
        }
    }

    impl Shared {
        fn lock(&self) -> MutexGuard<'_, HashMap<u64, Arc<Pending>>> {
            // A poisoned map (a panic elsewhere) is still consistent.
            self.pending.lock().unwrap_or_else(|e| e.into_inner())
        }

        fn report(&self, p: &Pending, name: Option<String>, status: i32) {
            if !p.reported.swap(true, Ordering::AcqRel) {
                let _ = self.sink.deliver(PtrResult {
                    ip: p.ip,
                    token: p.token,
                    name,
                    status,
                });
            }
        }

        pub(super) fn stop(&self) {
            self.stop.store(true, Ordering::Release);
            self.wake_timer();
        }

        fn wake_timer(&self) {
            if let Some(t) = self.timer.get() {
                t.unpark();
            }
        }

        pub(super) fn pending(&self) -> usize {
            self.lock().len()
        }

        pub(super) fn cancel_all(&self) {
            let all: Vec<Arc<Pending>> = self.lock().values().cloned().collect();
            for p in all {
                self.report(&p, None, STATUS_CANCELLED);
                cancel(&p);
            }
        }

        pub(super) fn query(
            self: &Arc<Self>,
            ip: Ipv4Addr,
            servers: &[Ipv4Addr],
            if_index: u32,
            timeout_ms: u32,
            token: u64,
        ) -> io::Result<()> {
            let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms.max(1)));
            // Windows 11 refuses InterfaceIndex together with an explicit
            // server list (ERROR_INVALID_PARAMETER, measured): after the
            // first refusal the index is no longer passed. The server
            // list alone already fixes where the query goes.
            let use_index = if_index != 0 && !self.index_refused.load(Ordering::Relaxed);
            if use_index {
                match self.issue(ip, servers, if_index, deadline, token, true) {
                    Some(ERROR_INVALID_PARAMETER) => {
                        self.index_refused.store(true, Ordering::Relaxed);
                    }
                    _ => return Ok(()),
                }
            }
            self.issue(ip, servers, 0, deadline, token, false);
            Ok(())
        }

        /// One `DnsQueryEx` call. With `probe_index`, a synchronous
        /// ERROR_INVALID_PARAMETER is returned instead of reported (the
        /// caller retries without the interface index); otherwise every
        /// outcome is reported. Returns the synchronous status, `None`
        /// when the query is pending.
        fn issue(
            self: &Arc<Self>,
            ip: Ipv4Addr,
            servers: &[Ipv4Addr],
            if_index: u32,
            deadline: Instant,
            token: u64,
            probe_index: bool,
        ) -> Option<i32> {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let p = Arc::new(Pending {
                id,
                ip,
                token,
                deadline,
                reported: AtomicBool::new(false),
                started: AtomicBool::new(false),
                done: AtomicBool::new(false),
                shared: Arc::downgrade(self),
                name: crate::sys::wide_z(&super::ptr_name(ip)),
                servers: UnsafeCell::new(ServerList::new(servers)),
                request: UnsafeCell::new(dns::DNS_QUERY_REQUEST::default()),
                result: UnsafeCell::new(dns::DNS_QUERY_RESULT {
                    Version: dns::DNS_QUERY_RESULTS_VERSION1,
                    ..Default::default()
                }),
                cancel: UnsafeCell::new(dns::DNS_QUERY_CANCEL::default()),
            });
            self.lock().insert(id, p.clone());
            // The timer thread may be parked with nothing pending.
            self.wake_timer();
            // The reference Windows holds until the callback (or taken
            // back below on a synchronous completion).
            let ctx = Arc::into_raw(p.clone()) as *mut c_void;
            // SAFETY: nobody reads or writes `request` before DnsQueryEx;
            // the pointers go into the same heap block (the name's Vec
            // buffer and the server list), which `ctx` keeps alive.
            unsafe {
                *p.request.get() = dns::DNS_QUERY_REQUEST {
                    Version: dns::DNS_QUERY_REQUEST_VERSION1,
                    QueryName: p.name.as_ptr(),
                    QueryType: dns::DNS_TYPE_PTR,
                    QueryOptions: u64::from(
                        dns::DNS_QUERY_STANDARD
                            | dns::DNS_QUERY_NO_MULTICAST
                            | dns::DNS_QUERY_BYPASS_CACHE,
                    ),
                    pDnsServerList: p.servers.get().cast(),
                    InterfaceIndex: if_index,
                    pQueryCompletionCallback: Some(on_complete),
                    pQueryContext: ctx,
                };
            }
            // SAFETY: the request, everything it points to, `result` and
            // `cancel` are part of `p`'s heap block, which the context
            // reference keeps alive until the callback ran. That
            // reference is released by the callback, or below when no
            // callback will come.
            let status =
                unsafe { dns::DnsQueryEx(p.request.get(), p.result.get(), p.cancel.get()) };
            if status == DNS_REQUEST_PENDING {
                p.started.store(true, Ordering::Release);
                return None;
            }
            // Completed synchronously (success or failure): no callback.
            // Take the context reference back.
            // SAFETY: the pointer came from Arc::into_raw above and
            // Windows will not use it.
            let ctx = unsafe { Arc::from_raw(ctx as *const Pending) };
            if probe_index && status == ERROR_INVALID_PARAMETER {
                // Not reported: the caller retries. Nothing to free (no
                // records on a parameter error).
                ctx.done.store(true, Ordering::Release);
                self.lock().remove(&ctx.id);
            } else {
                complete(&ctx, status);
            }
            Some(status)
        }
    }

    /// The `DnsQueryEx` completion callback.
    unsafe extern "system" fn on_complete(
        ctx: *const c_void,
        _results: *mut dns::DNS_QUERY_RESULT,
    ) {
        if ctx.is_null() {
            return;
        }
        // SAFETY: `ctx` is the reference handed over by Arc::into_raw in
        // `query`; Windows calls this exactly once per pending query.
        let p = unsafe { Arc::from_raw(ctx as *const Pending) };
        // SAFETY: Windows has finished writing the result block.
        let status = unsafe { (*p.result.get()).QueryStatus };
        complete(&p, status);
    }

    /// Reads and frees the records, reports, forgets the query.
    fn complete(p: &Arc<Pending>, status: i32) {
        p.done.store(true, Ordering::Release);
        // SAFETY: the DNS API is done with the result block (synchronous
        // return or completion callback).
        let records = unsafe { (*p.result.get()).pQueryRecords } as *mut dns::DNS_RECORDW;
        let name = if status == 0 && !records.is_null() {
            // SAFETY: a record list returned by DnsQueryEx (always the
            // Unicode DNS_RECORDW form), valid until DnsFree below.
            unsafe { first_ptr(records) }
        } else {
            None
        };
        if !records.is_null() {
            // SAFETY: the list came from DnsQueryEx and is freed once.
            unsafe { dns::DnsFree(records as *const c_void, dns::DnsFreeRecordList) };
        }
        if let Some(shared) = p.shared.upgrade() {
            shared.report(p, name, status);
            shared.lock().remove(&p.id);
        }
    }

    /// The first PTR target in a record list.
    ///
    /// # Safety
    ///
    /// `rec` is a valid DNS_RECORDW list.
    unsafe fn first_ptr(mut rec: *const dns::DNS_RECORDW) -> Option<String> {
        for _ in 0..MAX_RECORDS {
            if rec.is_null() {
                return None;
            }
            // SAFETY: `rec` is a valid, non-null record of the list.
            let r = unsafe { &*rec };
            if r.wType == dns::DNS_TYPE_PTR {
                // SAFETY: for a PTR record the union holds DNS_PTR_DATAW,
                // whose pNameHost is a NUL-terminated string (or null).
                let s = unsafe { crate::sys::from_wide_ptr(r.Data.PTR.pNameHost) };
                if !s.is_empty() {
                    return Some(s.chars().take(MAX_NAME_CHARS).collect());
                }
            }
            rec = r.pNext;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptr_name_reverses_octets() {
        assert_eq!(
            ptr_name(Ipv4Addr::new(192, 0, 2, 17)),
            "17.2.0.192.in-addr.arpa"
        );
        assert_eq!(ptr_name(Ipv4Addr::LOCALHOST), "1.0.0.127.in-addr.arpa");
    }

    #[cfg(not(windows))]
    #[test]
    fn off_windows_unsupported() {
        let (tx, _rx) = std::sync::mpsc::channel();
        assert_eq!(
            PtrResolver::new(tx).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
}
