//! Asynchronous ICMP echo from one alertable thread (SPEC.md §1.2): the
//! core of liveness detection.
//!
//! A [`Pinger`] owns one worker thread. That thread owns the
//! `IcmpCreateFile` handle and a fixed slab of reply buffers, one per
//! request in flight (`max_outstanding`). Its loop:
//!
//! 1. takes requests from the channel while a slot is free and calls
//!    `IcmpSendEcho2Ex(handle, no event, APC, slot, source, target, 32-byte
//!    payload, no options, slot buffer, timeout)`, which normally returns
//!    `ERROR_IO_PENDING`; an immediate error is reported right away;
//! 2. waits alertably (`SleepEx(10, TRUE)`): the kernel completes requests
//!    by queueing an APC to *this* thread, which runs inside `SleepEx`,
//!    parses the buffer (`IcmpParseReplies`) and sends an [`EchoReply`];
//! 3. checks its own deadline per slot (timeout + [`DEADLINE_MARGIN_MS`]):
//!    a request the kernel never completes is reported as
//!    [`EchoStatus::TimedOut`], but its slot stays reserved until the APC
//!    does arrive (see the invariant below).
//!
//! While nothing is in flight the thread blocks on the channel, so an idle
//! `Pinger` costs no wake-ups.
//!
//! **Buffer invariant.** A slot's buffer and the slot itself (its address
//! is the APC context) are handed to the kernel by `IcmpSendEcho2Ex` and
//! may be written until the completion APC for that request has run. A
//! slot is therefore reused only after its APC ran, the slab is never
//! moved or resized, and it is freed only when no request is pending. A
//! slot whose send failed synchronously is reused only after the next
//! alertable wait, so a stray completion APC for the failed call (if
//! Windows queues one) cannot complete a later request on it. If
//! requests are still pending when the thread gives up waiting (they never
//! completed even after the handle was closed), the slab is leaked instead
//! of freed.
//!
//! Dropping the `Pinger` stops sending (queued requests are discarded) and
//! lets the thread drain in the background: it keeps waiting alertably
//! until every pending request has completed, at most until the longest
//! deadline, then closes the handle. [`Pinger::close`] does the same and
//! waits for it.

use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::thread::JoinHandle;

use crate::wsa::ReplySink;

/// Bytes of echo payload sent with every request (as `ping.exe`).
pub const PAYLOAD_LEN: usize = 32;

/// Added to a request's timeout for the thread's own deadline: if the
/// kernel has not completed the request by then, it is reported as timed
/// out.
pub const DEADLINE_MARGIN_MS: u32 = 500;

/// Timeouts are clamped to `1..=MAX_TIMEOUT_MS`.
pub const MAX_TIMEOUT_MS: u32 = 60_000;

/// The outcome of one echo request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EchoStatus {
    /// An echo reply arrived (`IP_SUCCESS`).
    Ok,
    /// No reply within the timeout (`IP_REQ_TIMED_OUT`, or the thread's own
    /// deadline).
    TimedOut,
    /// An ICMP destination unreachable (net, host, protocol or port;
    /// `IP_DEST_*_UNREACHABLE`, or the generic `IP_DEST_UNREACHABLE`),
    /// including "host unreachable" generated locally when ARP fails.
    DestUnreachable,
    /// Any other status or Win32 error code (`IP_*` 11000+, or an error
    /// `IcmpSendEcho2Ex` returned immediately, such as
    /// `ERROR_NOT_ENOUGH_MEMORY`).
    Other(u32),
}

impl EchoStatus {
    /// The status for an `IP_STATUS` / Win32 error code.
    pub fn from_code(code: u32) -> EchoStatus {
        match code {
            0 => EchoStatus::Ok,
            11010 => EchoStatus::TimedOut,
            11002..=11005 | 11040 => EchoStatus::DestUnreachable,
            c => EchoStatus::Other(c),
        }
    }

    /// Whether this is [`EchoStatus::Ok`].
    pub fn is_ok(self) -> bool {
        self == EchoStatus::Ok
    }
}

/// The result of one [`Pinger::ping`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EchoReply {
    /// The address that was pinged (not necessarily the one that answered:
    /// an unreachable may come from a router or from this PC).
    pub ip: Ipv4Addr,
    /// The caller's token from [`Pinger::ping`].
    pub token: u64,
    /// What happened.
    pub status: EchoStatus,
    /// The round-trip time in milliseconds (`RoundTripTime`; 0 unless
    /// [`EchoStatus::Ok`]; Windows reports 0 for sub-millisecond replies).
    pub rtt_ms: u32,
    /// The TTL of the reply's IP header (0 unless [`EchoStatus::Ok`]).
    pub ttl: u8,
}

/// One queued request.
#[cfg_attr(not(windows), allow(dead_code))]
struct Request {
    ip: Ipv4Addr,
    timeout_ms: u32,
    token: u64,
    /// The [`Pinger::cancel_queued`] generation the request was queued in.
    epoch: u64,
}

/// Asynchronous ICMP echo sender; see the module docs.
///
/// `Send + Sync`: [`ping`](Pinger::ping) takes `&self`, so one `Pinger` can
/// be shared by reference or `Arc`.
pub struct Pinger {
    requests: Option<Sender<Request>>,
    outstanding: Arc<AtomicUsize>,
    /// Bumped by [`Pinger::cancel_queued`]; older queued requests are
    /// discarded unsent.
    epoch: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Pinger {
    /// Opens an ICMP handle and starts the worker thread.
    ///
    /// * `source`: the address to send from (selects the interface);
    ///   `None` lets Windows pick by route.
    /// * `max_outstanding`: requests in flight at once (clamped to
    ///   `1..=4096`); more are queued.
    /// * `replies`: where every request's [`EchoReply`] goes, exactly once
    ///   per request that was sent (requests still queued when the `Pinger`
    ///   is dropped get none). A [`std::sync::mpsc::Sender`], or a bounded
    ///   [`std::sync::mpsc::SyncSender`] (a full channel drops the reply;
    ///   [`Pinger::outstanding`] still counts it as delivered). Replies are
    ///   delivered from inside the worker's completion APC, so the sink
    ///   must not block for long.
    ///
    /// Fails if `IcmpCreateFile` fails; `Unsupported` on other targets.
    pub fn new(
        source: Option<Ipv4Addr>,
        max_outstanding: usize,
        replies: impl ReplySink<EchoReply>,
    ) -> io::Result<Pinger> {
        #[cfg(windows)]
        {
            let (tx, rx) = std::sync::mpsc::channel();
            let outstanding = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let epoch = Arc::new(AtomicU64::new(0));
            let thread = imp::spawn(
                source.unwrap_or(Ipv4Addr::UNSPECIFIED),
                max_outstanding.clamp(1, 4096),
                rx,
                imp::Sink {
                    tx: Box::new(replies),
                    outstanding: Arc::clone(&outstanding),
                    epoch: Arc::clone(&epoch),
                },
                Arc::clone(&stop),
            )?;
            Ok(Pinger {
                requests: Some(tx),
                outstanding,
                epoch,
                stop,
                thread: Some(thread),
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (source, max_outstanding, replies);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "lanring-win: only available on Windows",
            ))
        }
    }

    /// Queues an echo request to `ip` (non-blocking). Its [`EchoReply`]
    /// carries `token`. `timeout_ms` is clamped to `1..=`[`MAX_TIMEOUT_MS`].
    pub fn ping(&self, ip: Ipv4Addr, timeout_ms: u32, token: u64) {
        let Some(tx) = &self.requests else {
            return;
        };
        self.outstanding.fetch_add(1, Ordering::SeqCst);
        let req = Request {
            ip,
            timeout_ms: timeout_ms.clamp(1, MAX_TIMEOUT_MS),
            token,
            epoch: self.epoch.load(Ordering::SeqCst),
        };
        if tx.send(req).is_err() {
            self.outstanding.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Requests queued or in flight whose reply has not been delivered yet.
    pub fn outstanding(&self) -> usize {
        self.outstanding.load(Ordering::SeqCst)
    }

    /// Discards every request queued so far that has not been sent yet:
    /// it gets no reply (the engine's `CancelAll`, SPEC.md §2.5). Requests
    /// already in flight still complete and report (the kernel owns their
    /// buffers until then); requests queued after this call run normally.
    pub fn cancel_queued(&self) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
    }

    /// Stops like `drop`, then waits until the worker thread has drained
    /// every pending request (bounded by the longest deadline) and closed
    /// the handle.
    pub fn close(mut self) {
        let thread = self.thread.take();
        drop(self);
        if let Some(t) = thread {
            let _ = t.join();
        }
    }
}

impl Drop for Pinger {
    /// Stops sending and lets the worker drain in the background (see the
    /// module docs).
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Disconnecting the channel wakes the thread if it is idle.
        self.requests = None;
        // The thread is detached; `close` joins it instead.
        drop(self.thread.take());
    }
}

#[cfg(windows)]
mod imp {
    use std::cell::{Cell, UnsafeCell};
    use std::ffi::c_void;
    use std::io;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::mpsc::{Receiver, TryRecvError};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        ERROR_IO_PENDING, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, IcmpCloseHandle, IcmpCreateFile, IcmpParseReplies, IcmpSendEcho2Ex,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    use windows_sys::Win32::System::Threading::SleepEx;

    use super::{DEADLINE_MARGIN_MS, EchoReply, EchoStatus, PAYLOAD_LEN, Request};
    use crate::wsa::ReplySink;

    /// The payload `ping.exe` sends.
    static PAYLOAD: [u8; PAYLOAD_LEN] = *b"abcdefghijklmnopqrstuvwabcdefghi";

    /// Reply buffer size: what the `IcmpSendEcho2Ex` docs require for the
    /// APC form (one `ICMP_ECHO_REPLY` + the payload + 8 bytes for an ICMP
    /// error + an `IO_STATUS_BLOCK`) plus 64 bytes of headroom, rounded up
    /// to 16.
    const REPLY_BUF_LEN: usize =
        (size_of::<ICMP_ECHO_REPLY>() + PAYLOAD_LEN + 8 + size_of::<IO_STATUS_BLOCK>() + 64)
            .next_multiple_of(16);

    /// One reply buffer, aligned for `ICMP_ECHO_REPLY` (pointer fields) and
    /// `IO_STATUS_BLOCK`.
    #[repr(C, align(16))]
    struct ReplyBuf([u8; REPLY_BUF_LEN]);

    /// What the worker reports through.
    pub(crate) struct Sink {
        pub(crate) tx: Box<dyn ReplySink<EchoReply>>,
        pub(crate) outstanding: Arc<AtomicUsize>,
        /// The current [`super::Pinger::cancel_queued`] generation.
        pub(crate) epoch: Arc<AtomicU64>,
    }

    impl Sink {
        fn deliver(&self, reply: EchoReply) {
            // Count first, so a consumer that sees the reply also sees the
            // smaller count.
            self.outstanding.fetch_sub(1, Ordering::SeqCst);
            let _ = self.tx.deliver(reply);
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum State {
        /// Not in use: the kernel holds no reference to the slot.
        Free,
        /// Sent; the kernel owns the buffer until the APC runs.
        Pending,
        /// Reported as timed out by the deadline, but the kernel still owns
        /// the buffer until the APC runs.
        Abandoned,
        /// `IcmpSendEcho2Ex` failed synchronously and the failure is
        /// already reported. The slot is held until the next alertable
        /// wait has returned: a completion APC queued by the failing call
        /// (not documented either way) has run by then, so it can never
        /// complete a later request that reused the slot.
        Quarantined,
    }

    /// One request in flight. Accessed through shared references only
    /// (`Cell` / `UnsafeCell`), from the worker loop and from APCs, which
    /// run on the same thread inside `SleepEx`.
    struct Slot {
        buf: UnsafeCell<ReplyBuf>,
        state: Cell<State>,
        ip: Cell<Ipv4Addr>,
        token: Cell<u64>,
        deadline: Cell<Instant>,
        /// The owning worker's state; outlives every pending request.
        worker: *const Worker,
    }

    /// The worker's shared state (boxed: slots point at it).
    struct Worker {
        sink: Sink,
        /// Slots that are Pending, Abandoned or Quarantined.
        busy: Cell<usize>,
    }

    /// The raw ICMP handle, movable to the worker thread.
    struct SendHandle(HANDLE);
    // SAFETY: an ICMP handle is a kernel file handle; any thread may use it.
    unsafe impl Send for SendHandle {}

    pub(crate) fn spawn(
        source: Ipv4Addr,
        slots: usize,
        rx: Receiver<Request>,
        sink: Sink,
        stop: Arc<AtomicBool>,
    ) -> io::Result<JoinHandle<()>> {
        // SAFETY: plain FFI call.
        let h = unsafe { IcmpCreateFile() };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let handle = SendHandle(h);
        let src = u32::from_ne_bytes(source.octets());
        let res = std::thread::Builder::new()
            .name("lanring-icmp".into())
            .spawn(move || {
                let handle = handle;
                run(handle.0, src, slots, rx, sink, stop);
            });
        if res.is_err() {
            // SAFETY: the thread did not start, so nobody else uses `h`.
            unsafe { IcmpCloseHandle(h) };
        }
        res
    }

    fn run(
        h: HANDLE,
        src: u32,
        nslots: usize,
        rx: Receiver<Request>,
        sink: Sink,
        stop: Arc<AtomicBool>,
    ) {
        let worker = Box::new(Worker {
            sink,
            busy: Cell::new(0),
        });
        let wp: *const Worker = &*worker;
        let now = Instant::now();
        // Never resized or moved: slot addresses are APC contexts.
        let slots: Box<[Slot]> = (0..nslots)
            .map(|_| Slot {
                buf: UnsafeCell::new(ReplyBuf([0; REPLY_BUF_LEN])),
                state: Cell::new(State::Free),
                ip: Cell::new(Ipv4Addr::UNSPECIFIED),
                token: Cell::new(0),
                deadline: Cell::new(now),
                worker: wp,
            })
            .collect();
        let mut cursor = 0usize;
        let mut drain_until: Option<Instant> = None;
        loop {
            if drain_until.is_none() {
                let mut stopping = stop.load(Ordering::SeqCst);
                if !stopping && worker.busy.get() == 0 {
                    // Idle: nothing can complete, so block without polling.
                    match rx.recv() {
                        // A request still queued when the Pinger was
                        // dropped is not sent.
                        Ok(_) if stop.load(Ordering::SeqCst) => {
                            worker.sink.outstanding.fetch_sub(1, Ordering::SeqCst);
                            stopping = true;
                        }
                        Ok(req) => submit(h, src, &slots, &mut cursor, &worker, req),
                        Err(_) => stopping = true,
                    }
                }
                while !stopping && worker.busy.get() < slots.len() {
                    if stop.load(Ordering::SeqCst) {
                        stopping = true;
                        break;
                    }
                    match rx.try_recv() {
                        Ok(req) => submit(h, src, &slots, &mut cursor, &worker, req),
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => stopping = true,
                    }
                }
                if stopping || stop.load(Ordering::SeqCst) {
                    // Requests never sent get no reply.
                    while rx.try_recv().is_ok() {
                        worker.sink.outstanding.fetch_sub(1, Ordering::SeqCst);
                    }
                    let margin = Instant::now() + Duration::from_millis(DEADLINE_MARGIN_MS.into());
                    let last = slots
                        .iter()
                        .filter(|s| s.state.get() == State::Pending)
                        .map(|s| s.deadline.get())
                        .max()
                        .map_or(margin, |d| d.max(margin));
                    drain_until = Some(last);
                }
            }
            if let Some(until) = drain_until
                && (worker.busy.get() == 0 || Instant::now() >= until)
            {
                break;
            }
            // SAFETY: plain FFI call; APCs queued to this thread run inside.
            unsafe { SleepEx(10, 1) };
            release_quarantined(&slots, &worker);
            let now = Instant::now();
            for s in slots.iter() {
                if s.state.get() == State::Pending && now >= s.deadline.get() {
                    s.state.set(State::Abandoned);
                    worker.sink.deliver(EchoReply {
                        ip: s.ip.get(),
                        token: s.token.get(),
                        status: EchoStatus::TimedOut,
                        rtt_ms: 0,
                        ttl: 0,
                    });
                }
            }
        }
        // Closing the handle makes the driver cancel what is still pending;
        // the cancellations complete through the same APCs.
        // SAFETY: the handle is owned by this thread and closed once.
        unsafe { IcmpCloseHandle(h) };
        for _ in 0..100 {
            if worker.busy.get() == 0 {
                break;
            }
            // SAFETY: plain FFI call.
            unsafe { SleepEx(10, 1) };
            release_quarantined(&slots, &worker);
        }
        if worker.busy.get() != 0 {
            // Keep the exactly-once promise for requests the kernel never
            // completed (not observed in practice) ...
            for s in slots.iter() {
                if s.state.get() == State::Pending {
                    s.state.set(State::Abandoned);
                    worker.sink.deliver(EchoReply {
                        ip: s.ip.get(),
                        token: s.token.get(),
                        status: EchoStatus::TimedOut,
                        rtt_ms: 0,
                        ttl: 0,
                    });
                }
            }
            // ... but the kernel may still write into the buffers: never
            // free them.
            std::mem::forget(slots);
            std::mem::forget(worker);
        }
    }

    /// Frees the slots of synchronous failures; called right after an
    /// alertable wait returned (see [`State::Quarantined`]).
    fn release_quarantined(slots: &[Slot], worker: &Worker) {
        for s in slots.iter() {
            if s.state.get() == State::Quarantined {
                s.state.set(State::Free);
                worker.busy.set(worker.busy.get().saturating_sub(1));
            }
        }
    }

    /// Sends one request from a free slot (the caller checked that one is
    /// free), or discards it unsent when `cancel_queued` came after it.
    fn submit(
        h: HANDLE,
        src: u32,
        slots: &[Slot],
        cursor: &mut usize,
        worker: &Worker,
        req: Request,
    ) {
        if req.epoch != worker.sink.epoch.load(Ordering::SeqCst) {
            worker.sink.outstanding.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        let n = slots.len();
        let Some(slot) = (0..n)
            .map(|k| (*cursor + k) % n)
            .find(|&i| slots.get(i).is_some_and(|s| s.state.get() == State::Free))
            .and_then(|i| {
                *cursor = (i + 1) % n;
                slots.get(i)
            })
        else {
            // Unreachable while busy < len; report rather than drop.
            worker.sink.deliver(EchoReply {
                ip: req.ip,
                token: req.token,
                status: EchoStatus::Other(8), // ERROR_NOT_ENOUGH_MEMORY
                rtt_ms: 0,
                ttl: 0,
            });
            return;
        };
        slot.ip.set(req.ip);
        slot.token.set(req.token);
        slot.deadline.set(
            Instant::now() + Duration::from_millis(u64::from(req.timeout_ms + DEADLINE_MARGIN_MS)),
        );
        slot.state.set(State::Pending);
        worker.busy.set(worker.busy.get() + 1);
        let ctx: *const Slot = slot;
        // SAFETY: the buffer and the slot (the APC context) stay valid and
        // unmoved until the APC for this request has run (module
        // invariant); the payload is static; no options, no event.
        let rc = unsafe {
            IcmpSendEcho2Ex(
                h,
                std::ptr::null_mut(),
                Some(on_complete),
                ctx.cast::<c_void>(),
                src,
                u32::from_ne_bytes(req.ip.octets()),
                PAYLOAD.as_ptr().cast(),
                PAYLOAD_LEN as u16,
                std::ptr::null(),
                slot.buf.get().cast(),
                REPLY_BUF_LEN as u32,
                req.timeout_ms,
            )
        };
        if rc != 0 {
            // Completed synchronously: the APC is still queued and reports.
            return;
        }
        // SAFETY: plain FFI call, right after the failing call.
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            return;
        }
        // Failed synchronously: the kernel holds no reference to the
        // buffer, but a stray completion APC may still be queued for this
        // context, so the slot is reused only after the next alertable
        // wait (it stays counted in `busy` until then).
        slot.state.set(State::Quarantined);
        worker.sink.deliver(EchoReply {
            ip: req.ip,
            token: req.token,
            status: if err == 0 {
                EchoStatus::Other(0)
            } else {
                EchoStatus::from_code(err)
            },
            rtt_ms: 0,
            ttl: 0,
        });
    }

    /// The completion APC (`PIO_APC_ROUTINE`), run by `SleepEx` on the
    /// worker thread.
    ///
    /// # Safety
    ///
    /// Called by the kernel with the `ctx` given to `IcmpSendEcho2Ex`: a
    /// live `Slot` of the worker's slab (module invariant).
    unsafe extern "system" fn on_complete(
        ctx: *mut c_void,
        iosb: *mut IO_STATUS_BLOCK,
        _reserved: u32,
    ) {
        if ctx.is_null() {
            return;
        }
        // SAFETY: `ctx` is a live slot (see above); shared access only.
        let slot = unsafe { &*ctx.cast_const().cast::<Slot>() };
        // SAFETY: the worker outlives every pending request.
        let worker = unsafe { &*slot.worker };
        let was = slot.state.get();
        if was == State::Free {
            // No request of ours is in flight on this slot: touching the
            // accounting would let a later drain free buffers the kernel
            // still owns. (A stray APC for a send that failed
            // synchronously finds its slot Quarantined, not Free, and is
            // absorbed below.)
            return;
        }
        // From here on the kernel no longer touches the buffer.
        slot.state.set(State::Free);
        worker.busy.set(worker.busy.get().saturating_sub(1));
        if was != State::Pending {
            // Abandoned (the deadline already reported it) or Quarantined
            // (the synchronous failure already reported it).
            return;
        }
        let nt = if iosb.is_null() {
            0
        } else {
            // SAFETY: the kernel passes the request's live IO_STATUS_BLOCK.
            unsafe { (*iosb).Anonymous.Status }
        };
        // SAFETY: the request completed; the buffer is ours again.
        let (status, rtt_ms, ttl) = unsafe { parse(slot.buf.get(), nt) };
        worker.sink.deliver(EchoReply {
            ip: slot.ip.get(),
            token: slot.token.get(),
            status,
            rtt_ms,
            ttl,
        });
    }

    /// Decodes a completed reply buffer.
    ///
    /// # Safety
    ///
    /// `buf` is a slot buffer whose request has completed.
    unsafe fn parse(buf: *mut ReplyBuf, nt_status: i32) -> (EchoStatus, u32, u8) {
        // SAFETY: the buffer and size are the ones given to IcmpSendEcho2Ex.
        let n = unsafe { IcmpParseReplies(buf.cast(), REPLY_BUF_LEN as u32) };
        // SAFETY: the buffer is aligned and large enough for one
        // ICMP_ECHO_REPLY (plain data; its pointers are not followed).
        let reply = unsafe { std::ptr::read(buf.cast::<ICMP_ECHO_REPLY>()) };
        if n > 0 {
            let status = EchoStatus::from_code(reply.Status);
            if status.is_ok() {
                return (status, reply.RoundTripTime, reply.Options.Ttl);
            }
            return (status, 0, 0);
        }
        // SAFETY: plain FFI call, right after IcmpParseReplies.
        let err = unsafe { GetLastError() };
        let code = if err != 0 {
            err
        } else if reply.Status != 0 {
            reply.Status
        } else {
            nt_status as u32
        };
        let status = if code == 0 {
            EchoStatus::Other(0)
        } else {
            EchoStatus::from_code(code)
        };
        (status, 0, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_codes() {
        assert_eq!(EchoStatus::from_code(0), EchoStatus::Ok);
        assert_eq!(EchoStatus::from_code(11010), EchoStatus::TimedOut);
        for c in 11002..=11005 {
            assert_eq!(EchoStatus::from_code(c), EchoStatus::DestUnreachable);
        }
        assert_eq!(EchoStatus::from_code(11040), EchoStatus::DestUnreachable);
        assert_eq!(EchoStatus::from_code(11013), EchoStatus::Other(11013));
        // IP_NO_RESOURCES stays raw: the engine's NeighborCacheFull hint.
        assert_eq!(EchoStatus::from_code(11006), EchoStatus::Other(11006));
        assert_eq!(EchoStatus::from_code(8), EchoStatus::Other(8));
        assert!(EchoStatus::Ok.is_ok());
        assert!(!EchoStatus::TimedOut.is_ok());
    }

    #[test]
    fn pinger_is_send_and_sync() {
        fn check<T: Send + Sync>() {}
        check::<Pinger>();
    }

    #[cfg(not(windows))]
    #[test]
    fn unsupported_off_windows() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let err = Pinger::new(None, 16, tx).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }
}
