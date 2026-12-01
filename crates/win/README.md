# lanring-win

Windows primitives for LanRing: see the crate docs (`src/lib.rs`) and
SPEC.md §1.2. This file records design notes and the measurements taken on
a real Windows host (SPEC.md §7).

## M1 gate: summary

All numbers come from one machine, the author's PC (Windows 11,
standard user, wired Gigabit Ethernet, Private profile). No clean
VMs and no Public-profile network were available. Details and method are
in the sections below.

| SPEC §7 item | result | consequence for the design |
|---|---|---|
| 1. outstanding `IcmpSendEcho2Ex` + APC | No limit hit: 256 to 4096 in flight to loopback, all accepted and all `Ok`. 256 replies take 26–35 ms. | Keep 256 per batch; the cap protects the neighbor cache, not the ICMP API. `IP_NO_RESOURCES` (11006) stays `Other(11006)` as the `NeighborCacheFull` signal. |
| 2. async IPv4 timeout | Honored as an upper bound: replies never came later than timeout + 6 ms. An unused on-link address can also end early: `TimedOut` after 339 ms of 500, `DestUnreachable` after 438 ms of 1000, or `DestUnreachable` after 3 ms of 2000 while its neighbor entry was already `Unreachable` (3 of 15 rounds). | The per-slot deadline (timeout + 500 ms) is only a safety net. On-link, `DestUnreachable` counts as "no answer", like `TimedOut`. An early completion says nothing about liveness, and the second kick at 1.2 s can come back at once from a cached `Unreachable` entry. |
| 3. `SIO_TCP_INITIAL_RTO` without admin | Works (`Rtt` 0 and unspecified). Closed port: 0.2 ms with it, 2029–2041 ms without. Fallback `TCP_MAXRTMS = 300` gives about 505 ms. 300 probes, cap 256: 69–84 ms. | Keep the ioctl. The 400 ms on-link TCP deadline is enough for a RST. `RtoIoctlUnavailable` stays as the fallback note. |
| 4. firewall | No rule and no dialog for unbound UDP + `sendto`, bind `0.0.0.0:0`, bind `<own IP>:0`, TCP connect, a loopback test listener, WinHTTP, or multicast with `IP_MULTICAST_IF`. 0 `lanring` rules after all host test runs. | Keep unbound sockets anyway: the Public profile and stricter policies are untested. The firewall-rule count stays part of the host checks. |
| 5. unicast replies to multicast | Private profile: one M-SEARCH got 15 replies from 2 devices, and one mDNS QU query got 2 replies from 2 devices. All arrived within 60 ms (±50 ms), and none came later in 3 s. | The 3 s collection window is generous; keep it, since `MX: 1` lets a device wait up to 1 s. The Public profile is unmeasured. |
| 8. Stale → Delay → Probe | Not observable: the gateway stays `Reachable`, and no other host may be probed. For the unused address, an echo made `Unreachable` → `Incomplete` within 100 ms and back after 1.2–2.6 s, and the `Unreachable` row then persists for 12 min or more. | SPEC §2.5 pacing must not count old `Unreachable` rows, or the 3 s cap ends every wait: pace on `Incomplete` plus the `Unreachable` rows added since the batch started. The 2–7 s confirm window and `ResolveIpNetEntry2` are still open (M2). |
| 9. `SendARP` for a dead host | Blocks for 4.18–4.19 s, then fails with error 67. | Not used by the pipeline (only by `probe_bench`). Liveness on-link comes from ICMP plus the neighbor table. |
| 10. `GetIpNetTable2` cost | 59 rows: 0.37 ms on average, p95 ≤ 0.44 ms, max 0.68 ms. | 100 ms polling costs < 0.4 % of one core. 300+ rows is unmeasured (it needs a sweep, M2). |
| 7, 13 | Not measured: item 7 needs a /23–/22 sweep, and item 13 needs HTTPS to LAN devices. Neither is allowed in M1. | Measure in the M2 real-LAN runs, with the author's exclude list. |

Other findings that change the design:

* **NBSTAT to the own IP gets no reply**, because NetBT does not answer
  itself. The self host's name comes from `computer_name()`, not from
  NBSTAT, and the host test records the missing reply instead of failing.
* **`DnsQueryEx` server entries need port 0** (port 53 gives error 87), and
  `InterfaceIndex` combined with a server list also gives 87. The resolver
  drops the index after the first refusal, so the server list alone decides
  where a query goes.
* **WinHTTP timeouts do not bound the whole exchange**: a silent TLS peer
  took up to 5.5 s for a 4 s total. `https_get` therefore runs on a worker
  thread with a hard deadline, and returns at total + 0–15 ms.
* Gateway ICMP RTT is 0.6–1.2 ms wall time (20 of 20 `Ok`). `adapters()`
  takes about 12 ms for 10 adapters.

## Adapters, neighbor table, ICMP

M1, agent A1: modules `adapters`, `neighbors`, `icmp` and the measurement
tool `examples/probe_bench.rs`.

### Design notes

* **`adapters()`** reads `GetAdaptersAddresses(AF_INET,
  INCLUDE_GATEWAYS | SKIP_ANYCAST | SKIP_MULTICAST)` into a 15 KB,
  8-byte-aligned buffer (retried with the size Windows asks for, plus
  slack, up to 4 times on `ERROR_BUFFER_OVERFLOW`). It joins the result by
  LUID with `GetIfTable2` for `HardwareInterface`, `ConnectorPresent`,
  `AccessType`, `PhysicalMediumType` and `TunnelType`. If
  `GetIfTable2` fails, the adapters are still returned, as not hardware and
  broadcast-capable.
* **Metric:** `Adapter::metric` is the IPv4 *interface* metric
  (`Ipv4Metric`, the `InterfaceMetric` of `Get-NetIPInterface`). The
  route metric of the default route is not added. Windows routes by
  interface + route metric, and the default route metric is 0 on ordinary
  adapters, so the order is the same.
* **`rank()`** (SPEC §2.5) is pure and unit-tested on Linux. It keeps
  adapters that are up, have IPv4 and are not loopback, and sorts them by:
  routable IPv4 (not only 169.254), not a gateway-less VM switch (Hyper-V /
  WSL vEthernet, VirtualBox, VMware, recognized by name or OUI and never
  when `hardware`), not tunnel/PPP, has a gateway, lowest metric, hardware
  first, then `if_index`.
* **`computer_name()`** returns the DNS host name
  (`ComputerNameDnsHostname`: original case, no domain) and falls back to
  the NetBIOS name. NBSTAT returns the NetBIOS form, which is the same
  name upper-cased and cut to 15 characters.
* **`neighbors()`** keeps every `GetIpNetTable2(AF_INET)` row, including
  Windows' permanent multicast/broadcast entries and Incomplete/Unreachable
  rows. `mac` is `None` unless the address is exactly 6 bytes and not zero,
  broadcast or multicast. Consumers that want hosts filter on
  `mac.is_some()`.
* **`Pinger`** runs one thread that owns the ICMP handle and a fixed slab
  of 16-byte-aligned reply buffers: `ICMP_ECHO_REPLY` + 32-byte payload + 8
  + `IO_STATUS_BLOCK` + 64 bytes of headroom, 160 bytes on x64. The slot
  address is the APC context. A slot is reused only after its APC has run,
  even if the thread's own deadline (timeout + 500 ms) already reported it
  as timed out. On drop, queued requests are discarded and pending ones
  are drained alertably up to the longest deadline. Then the handle is
  closed and the thread waits up to 1 s more for the cancellation APCs. If
  any request is still pending after that, the slab is leaked rather than
  freed (the requests it still held are reported `TimedOut` first, so every
  sent request gets exactly one reply). While nothing is in flight, the
  thread blocks on the channel and never wakes up on its own.
* Replies go to a `ReplySink` like the socket workers' (a `Sender` or the
  engine's bounded `SyncSender`), delivered from inside the completion
  APC. `cancel_queued()` (the engine's `CancelAll`) discards every request
  not yet sent; requests in flight still report, because the kernel owns
  their buffers until their APC has run.
* An explicit source address on another interface than the route to the
  target fails at once (`IcmpSendEcho2Ex` returns 1214,
  `ERROR_INVALID_NETNAME`) and is reported as `EchoStatus::Other(1214)`.

### Measurements (SPEC §7)

Taken on the author's PC only: Windows 11, wired Gigabit
Ethernet, a home /24 with 4 resolved neighbors and 59 neighbor rows in
total. No clean VMs and no Public-profile network were available.
Traffic sent: loopback, this PC's own IP, ICMP to the default gateway, and
ARP/ICMP to one unused on-link address. Nothing went to the hosts the
author asked not to probe and nothing swept the LAN.

| item | result |
|---|---|
| 1. max outstanding `IcmpSendEcho2Ex` with APC | 256, 512, 1024, 2048 and 4096 echoes to 127.0.0.1… were all accepted (`ERROR_IO_PENDING`) and all answered `Ok`. There was **no error at any size**. The submit loop issues the whole batch before the thread next becomes alertable, so all n are in flight at once. Time until all replies were in: 26–35 ms (256), 52–67 ms (512), 110–156 ms (1024), 0.63–0.73 s (4096). The 256 default has ample headroom. |
| 2. async IPv4 timeout honored | Yes, as an upper bound. Unused on-link address, 5 rounds each: timeout 500 ms → `TimedOut` after 491–501 ms (one early case: 339 ms). 1000 ms → 996–1006 ms, `TimedOut` or `DestUnreachable` (one early case: 438 ms). 2000 ms → 1909–2001 ms, plus one `DestUnreachable` after 3 ms while the neighbor entry was Unreachable. A reply never came later than timeout + 6 ms, so the thread's own deadline (timeout + 500 ms) never fired. Callers must treat `DestUnreachable` like `TimedOut` for an on-link host that does not answer ARP. |
| 7. neighbor cache at 256 entries | Not measured: it needs a /23–/22 sweep, which is not allowed in M1. It is left for the M2 engine runs. |
| 8. Stale → Delay → Probe timing | Not observable here. The gateway stayed `Reachable` for all 90 s after one echo, because the PC's own traffic keeps confirming it, and no other host may be probed. For the unused address, the echo turned an `Unreachable` entry into `Incomplete` within 100 ms. It went back to `Unreachable` after 1.2–2.6 s (2 runs), while the echo itself ended after about 0.7 s (1000 ms timeout). The `Unreachable` row then stays: it was unchanged for the 60 s watched, and a passive read about 12 minutes after the last request still showed it. `ResolveIpNetEntry2` on Delay entries is still open. |
| 9. `SendARP` for a dead host | 4.18–4.19 s (3 runs), always error 67 (`ERROR_BAD_NET_NAME`). It blocks, so it is only good for measurements. |
| 10. `GetIpNetTable2` cost | 59 rows, 2 × 200 calls: average 365–374 µs, p50 356–363 µs, p95 413–439 µs, max 568–675 µs. At 100 ms polling that is under 0.4 % of one core. Not measured with 300+ rows, because filling the table needs a sweep; the cost is expected to grow about linearly (`snapshot_is_cheap` asserts < 10 ms per call). |
| gateway ICMP RTT | 20 echoes, 200 ms apart: all `Ok`, `RoundTripTime` 0 ms in 19 and 1 ms in 1. The wall time from submit to delivered reply was 0.6–1.2 ms (average 0.75 ms). TTL 64. |
| `adapters()` cost | about 12 ms for 10 adapters, mostly `GetAdaptersAddresses`. |

Host tests (`tests/a1_*.rs`) agree with PowerShell on this machine.
`Get-NetIPAddress` and `adapters()` list the same 12 addresses with
prefixes. Gateways match `Get-NetIPConfiguration` on 3 up interfaces, and
metric and state match `Get-NetIPInterface` on 10. `neighbors()` matches
`Get-NetNeighbor` on all 59 rows, with 0 state differences.

## Sockets, TCP probes, DNS, HTTP, Wake-on-LAN

M1, agent A2: modules `wsa`, `udp`, `tcp`, `dns`, `http`, `wol`, the
host tests `tests/a2_net.rs` and the measurement tool
`examples/net_probe.rs`.

### Design notes

* **`wsa`**: `WSAStartup(2.2)` once per process (a `OnceLock`, never
  cleaned up). Sockets come from `WSASocketW(.., WSA_FLAG_NO_HANDLE_INHERIT)`
  and are owned by std `UdpSocket` / `TcpStream`. The option helpers take
  any `AsSocket`. `FdSet<N>` (default 256) is `#[repr(C)] { u32, [SOCKET;
  N] }`, the same prefix as Winsock's 64-entry `FD_SET`. `select()` reads
  and writes only `fd_count` entries, so the cast to `*mut FD_SET` is sound
  while `fd_count <= N`, which `insert` enforces. `select` with only empty
  sets sleeps for the timeout instead of failing with `WSAEINVAL`.
  `ReplySink` lets the workers deliver into a `Sender` or a bounded
  `SyncSender` (a full bounded channel drops the item).
* **`UdpEndpoint`**: one unbound socket per `UdpKind` (`Nbns`, `Mdns`,
  `Ssdp`, `Wsd`, `Other(u8)`), non-blocking, `SIO_UDP_CONNRESET` off (an
  ICMP port unreachable never fails `recvfrom`), optional
  `IP_MULTICAST_IF`, multicast TTL 255 for mDNS and 2 for SSDP. The first
  `sendto` binds it to `0.0.0.0:<ephemeral>`. One receive thread
  `select`s over the sockets that have sent at least once (an unbound
  socket cannot be selected) with a 20 ms timeout and sleeps 5 ms while
  none has. It reads up to 256 datagrams per socket per round into a
  9000-byte buffer. Larger datagrams (`WSAEMSGSIZE`) and non-IPv4 senders
  are counted in `dropped()`. Drop stops and joins the thread.
* **`TcpProber`**: one thread, at most `max_sockets` (≤ 256) connects in
  flight, the rest queued. Per target: socket, `SIO_TCP_INITIAL_RTO {
  Rtt: 0, MaxSynRetransmissions: NO_SYN_RETRANSMISSIONS }` (a failure is
  recorded once in `rto_ioctl_supported()` and the ioctl is not tried
  again), `FIONBIO`, `SO_LINGER {1, 0}`, `TCP_FAIL_CONNECT_ON_ICMP_ERROR`
  (failure ignored), `connect`. Then `select(write, except)` rounds of at
  most 10 ms and `SO_ERROR`: 0 = `Open`, `WSAECONNREFUSED` = `Closed`,
  `WSAEHOSTUNREACH` / `WSAENETUNREACH` / `WSAEHOSTDOWN` = `Unreachable`,
  `WSAETIMEDOUT` or the probe's own deadline = `Filtered`, else
  `Error(code)`. The deadline counts from `connect`, not from queueing.
  `cancel_all` closes every in-flight socket (a RST, thanks to linger 0)
  and drops the queue without results. `RtoMode::Off` exists for
  measurements.
* **`PtrResolver`**: `DnsQueryEx` v1, `DNS_TYPE_PTR`, `STANDARD |
  NO_MULTICAST | BYPASS_CACHE`, `pDnsServerList` = the given IPv4 servers
  (up to 4). Each query's request data, `DNS_QUERY_RESULT` and
  `DNS_QUERY_CANCEL` live in one `Arc`; one reference is the query context
  and is taken back by the callback, or at once on a synchronous return,
  so Windows never sees freed memory. A timer thread (25 ms) enforces the
  query's own deadline: it reports `STATUS_TIMEOUT` and calls
  `DnsCancelQuery`. `cancel_all` reports `STATUS_CANCELLED` and cancels.
  Every query yields exactly one `PtrResult`. Records are freed with
  `DnsFree(.., DnsFreeRecordList)`.
  * Server entries must use **port 0**. An explicit port 53 makes every
    query fail synchronously with `ERROR_INVALID_PARAMETER` (87, measured).
  * On this Windows 11 build, `InterfaceIndex` **together with** a server
    list also fails with 87 (measured). The resolver tries the index
    once, then sends every later query without it
    (`interface_index_refused()` reports this). The server list alone
    decides where the query goes.
* **`http_get`** (std `TcpStream::connect_timeout`, read timeout set to
  what is left of the overall deadline before each read) sends exactly
  `GET {path} HTTP/1.0`, `Host: {ip}[:port]`, `User-Agent: LanRing/<ver>`,
  `Accept: text/html`, `Connection: close` and returns the raw bytes up to
  `cap`. The path must start with `/` and be printable ASCII without
  spaces, ≤ 512 bytes. Bytes received before the deadline are returned;
  nothing at all is `TimedOut`.
* **`https_get` / `winhttp_get`** use WinHTTP as in SPEC §1.2 (no proxy;
  cookies, redirects, authentication and keep-alive off; autologon HIGH;
  unknown CA / CN / date ignored; resolve 400 ms, connect as given, send
  and receive `min(total, 1 s)`). They also set `CONNECT_RETRIES = 1` and
  `RECEIVE_RESPONSE_TIMEOUT` = what is left of `total`. The raw shape is
  the same as `http_get`'s: the status line and headers from
  `WINHTTP_QUERY_RAW_HEADERS_CRLF` (UTF-16 narrowed to bytes, code units
  above 0xFF become `?`, `Transfer-Encoding` lines dropped because WinHTTP
  already de-chunked the body), an empty line, then the body.
  WinHTTP's per-phase timeouts do not bound the whole exchange: against a
  silent loopback TLS peer a 0.5–4 s `total` took 1.4–5.5 s (error 12002
  or 12029), even with one connect attempt. So the synchronous exchange
  runs on a short-lived worker thread. The caller waits at most `total`,
  then takes what has arrived. A worker that is still blocked finishes on
  WinHTTP's next timeout and closes its own handles, so no handle is
  shared between threads. With this, the same test returned after
  `total` + 0–15 ms in all 6 runs.
* **`wol::send_broadcast`**: one unbound UDP socket with `SO_BROADCAST`,
  `repeats` clamped to 1..=10, gap ≤ 1 s. The packet comes from
  `lanring-core::proto::wol`.

### Measurements (SPEC §7)

Same PC and network as above (Windows 11, standard user, the
LAN adapter's profile is **Private**; a second, gateway-less adapter is
Public). Traffic: loopback, this PC's own IP, one PTR query to the
adapter's private DNS server, one SSDP M-SEARCH and one mDNS query.

| item | result |
|---|---|
| 3. `SIO_TCP_INITIAL_RTO` without admin | **Supported** (`Rtt` 0 and `Rtt` unspecified both work). Closed port, median of 3: **0.2 ms** with the ioctl, **2029–2041 ms** without it (Windows retries the SYN after a RST), on 127.0.0.1 and on the own IP alike. Fallback `TCP_MAXRTMS = 300`: the setsockopt works, closed port after about 503–508 ms. Open loopback port: 0.3–0.5 ms. 300 probes (cap 256, half open, half closed on 127.0.0.2…): all 300 classified correctly in 69–84 ms. |
| 4. firewall | See "Firewall" below: no rule and no dialog for any variant. |
| 5. unicast replies to multicast | One SSDP M-SEARCH (`ssdp:all`, MX 1) and one mDNS `_services._dns-sd._udp.local` PTR query with the QU bit, from unbound sockets with `IP_MULTICAST_IF`, Private profile: **15 SSDP replies from 2 devices** and **2 mDNS replies from 2 devices**, none from this PC, none dropped. All of them were in within 60 ms. The reading thread then still polled a newly sent socket every 50 ms, so arrival times are only accurate to 50 ms (now 20 ms). Nothing came later in the 3 s window. Public profile: not measured (no such network). |
| 13. WinHTTP against old TLS devices | Not measured: it needs HTTPS requests to LAN devices, which M1 does not allow. Only loopback was tested: a plain WinHTTP GET took 14–16 ms, and TLS against a plain listener fails within `total`. |
| NBSTAT to the own IP | **No reply.** NetBIOS over TCP/IP is on (option "default", NetBT is listening on the own IP's UDP 137, local names are registered), but NetBT does not answer an NBSTAT sent to itself: `nbtstat -A <own IP>` gets no name table either. The test records this instead of failing. NBSTAT to other hosts is for the M2 engine runs. |
| DNS PTR | 127.0.0.1 → answered by the local DNS client (status 0) in 1–9 ms. Own IP against the private DNS server → NXDOMAIN (9003) in ≤ 1 ms. `cancel_all` on 32 queries: every query reported once, 9–22 of them as cancelled (the rest had already completed; a loopback "server" answers within a millisecond), all callbacks in before `cancel_all` returned. |
| Wake-on-LAN | 3 sends to 127.255.255.255:9 with the synthetic MAC 02:00:00:00:00:01, 100 ms apart: OK, 200 ms. |

Host tests: `tests/a2_net.rs`, 11 tests, opt-in with `LANRING_NET_TESTS=1`
(`=lan` adds the DNS PTR to the LAN's DNS server and the WoL send; M4
review: the PTR used to go out with `=1`, the only packet of `=1` that
left the PC). All green on this machine.

## Firewall

Method: the exes run from the stable path `%TEMP%\lanring-dev\fixed`
(`LANRING_WIN_FIXED=1`). Each `net_probe` step keeps its socket open for
4 s. A PowerShell watcher runs from 2 s before each step to 7 s after. It
counts firewall application filters whose program path contains
`lanring` (`Get-NetFirewallApplicationFilter`; a standard user can read
them) and visible top-level windows whose title matches the
security-alert / firewall titles (English, Ukrainian and Russian). It
never takes screenshots.

| step | rules before → after | alert window |
|---|---|---|
| (a) unbound UDP socket + `sendto` (own IP) | 0 → 0 | none |
| (b) explicit bind `0.0.0.0:0` + `sendto` | 0 → 0 | none |
| (c) explicit bind `<own IP>:0` + `sendto` | 0 → 0 | none |
| `TcpProber` connect to the own IP | 0 → 0 | none |
| TCP listener on `127.0.0.1:0` (test helper) | 0 → 0 | none |
| WinHTTP GET to a loopback listener | 0 → 0 | none |
| SSDP + mDNS multicast with `IP_MULTICAST_IF` | 0 → 0 | none |
| whole `a2_net` test suite | 0 → 0 | none |

So on this PC (Private profile, standard user) none of these variants
creates a rule or shows the dialog, explicit ephemeral binds included.
LanRing still uses only unbound sockets: they are the variant least
likely to trigger the dialog on a Public network or under a stricter
policy, which could not be tested here. The watcher only proves that no
window title matched. It was never shown to catch a real alert, because
provoking one would need a listener on a LAN-facing address.

## GUI helpers (M3)

`process`, `shell`, `com` and `test_util` arrived with the GUI, copied and
trimmed from RingScan's `ringscan-win`:

* `process`: `is_elevated`, `ui_lang_ukrainian`, `disable_error_dialogs`
  (no "restart as administrator": LanRing needs no admin rights).
* `shell`: `open_target` (ShellExecuteEx "open" on a target that passes
  `validate_target`: an `http://` / `https://` URL with a host, or `\\`
  plus an IPv4 literal; no whitespace, quotes, control characters or
  `<>|^`; at most 2048 bytes), `spawn_console` (`CREATE_NEW_CONSOLE`) and
  `spawn_program` (absolute program paths only), `copy_to_clipboard`,
  `ensure_com`. The GUI calls them on its shell thread.
* `com`: `ComInit` (a single-threaded apartment, left initialized by
  `ensure_com` for the shell).
* `test_util`: scratch directories under `%TEMP%\lanring-dev`.

Tests: target validation (Linux), relative programs refused, `spawn_program`
runs `cmd.exe` and writes a file in a scratch directory (Windows host, no
window), nested `ComInit`, the process queries. The clipboard test only
writes with `LANRING_CLIPBOARD_TEST` set (the clipboard is the user's).
The new windows-sys features: `Win32_System_Com`,
`Win32_System_DataExchange`, `Win32_System_Diagnostics_Debug`,
`Win32_System_Ole`, `Win32_System_Registry` (needed by
`SHELLEXECUTEINFOW`), `Win32_System_SystemServices`, `Win32_UI_Shell`,
`Win32_UI_WindowsAndMessaging`.

## Review (M1)

An adversarial pass over the whole crate after the two builders. Changes:

* `Pinger::new` takes `impl ReplySink<EchoReply>` (a `Sender` still
  works), so all workers can feed the engine's one inbound channel
  (SPEC §2.1). New `Pinger::cancel_queued()` for `CancelAll`.
* ICMP completion APC: an APC for a slot that is not in use no longer
  touches the busy count. Before, such a stray APC (not expected: Windows
  queues none for a send that fails synchronously) would have let the
  drain finish early and free buffers the kernel still owned.
* ICMP: requests still pending when the worker gives up after closing the
  handle are reported `TimedOut` before the slab is leaked, so
  `outstanding()` returns to 0. `IP_DEST_UNREACHABLE` (11040) maps to
  `DestUnreachable`. `IP_NO_RESOURCES` (11006) stays `Other(11006)`, for
  the engine's `NeighborCacheFull` note.
* DNS: the `DNS_QUERY_REQUEST` now lives in the query's heap block next to
  the name, server list, result and cancel handle. Before, it was a stack
  local of a function that returns while the query is pending, and the
  docs do not say whether `DnsQueryEx` copies it.
* `UdpEndpoint::new` refuses more kinds than one `FdSet` holds (256).
  Before, the extra sockets would never have been read.

Checked and found sound: the reply buffer size and alignment, the slot
lifetimes and `IcmpCloseHandle` ordering, the `GetIpNetTable2` /
`GetIfTable2` row walks and `FreeMibTable`, the `GetAdaptersAddresses`
buffer (8-aligned, unaligned `SOCKADDR` reads), `DnsFree`, the WinHTTP
handle order, the `FdSet` layout, the drop and join paths of every worker,
and the absence of `unwrap`, `expect` and indexing on OS or network data.

Open issues:

* `DnsCancelQuery` can still race a query that completes on its own: the
  `done` check narrows the window to a preemption between the check and the
  call, and our memory stays valid (the `Arc`), but whether dnsapi accepts a
  handle that just completed is not documented. Not observed.
* ~~A stray ICMP APC on a slot that was reused could still not be told
  apart from the new request's APC.~~ Fixed in the M5 audit: a slot whose
  send failed synchronously is `Quarantined` (still counted busy) until the
  next alertable wait has returned, by which time any APC the failing call
  queued has run, so the slot cannot be reused under it.
* `FdSet::insert` deduplicates linearly, so the TCP thread builds two sets
  in O(n²): about 65k comparisons per 10 ms round at 256 sockets. That is
  cheap, but it could use an unchecked push.
* ~~The UDP thread wakes every 5 ms while no socket has sent, and the DNS
  timer every 25 ms while the resolver exists, even when idle.~~ Fixed in
  M4 (see "M4" below).
* ~~WinHTTP: no `SECURE_PROTOCOLS` override, no
  `WINHTTP_NO_CLIENT_CERT_CONTEXT` retry.~~ Both added in M4; the LAN
  devices still fail for reasons WinHTTP cannot change (see "M4").

## M4

### HTTPS titles (SPEC.md §7 item 13)

M2 got 0 of 4 HTTPS titles (12175 ×3, 12152 ×1). `https_get` now:

* offers TLS 1.0 to 1.3 (`WINHTTP_OPTION_SECURE_PROTOCOLS`; WinHTTP's
  default leaves 1.0 and 1.1 out; the 1.3 bit is dropped where Windows
  refuses it), never SSL;
* also ignores `SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE` (with unknown CA,
  CN and date, set on the request before the send);
* retries within the same `total` deadline, at most 5 attempts in all
  (`next_attempt`, unit-tested): once with "no client certificate"
  (`WINHTTP_OPTION_CLIENT_CERT_CONTEXT` = null) after 12044, once as
  `HTTP/1.0` after 12152, and down `PROTOCOL_LADDER` (TLS 1.0–1.3, then
  1.2 alone, then 1.0 + 1.1) after a secure-channel failure (12175 with
  `WINHTTP_CALLBACK_STATUS_FLAG_SECURITY_CHANNEL_ERROR`, or without
  flags). A certificate failure the ignore flags do not cover (invalid
  or revoked certificate) is final;
* records each attempt (`https_get_traced`: protocols, HTTP/1.0, no
  client certificate, the error and the secure-failure flags from a
  `WINHTTP_CALLBACK_FLAG_SECURE_FAILURE` status callback).

SNI: WinHTTP sends none for an IP literal (and has no option for it), so
a server that needs a host name cannot be helped.

Measured (`examples/net_probe.rs https-titles`, GET `/` only, 4 s, to
the 4 LAN endpoints that had 443/8443 open in M2: 4 devices, none of
the excluded hosts among them; raw output in the git-ignored
`measure/m4-https-*`):

| | ok | failed |
|---|---|---|
| WinHTTP defaults, no retries (M2) | 0 | 4: 12175 ×2 (channel error), 12152 ×1, 12002 timeout ×1 |
| M4 (TLS 1.0–1.3 + retries) | 0 | 4: 12175 ×2 (channel error on every step of the ladder, 3 attempts each, 2–20 ms apiece), 12152 ×1 (also as HTTP/1.0), no answer within 4 s ×1 |

Why, from Windows' own `curl.exe` (Schannel, `-k`) against the same
endpoints: the two channel errors are `SEC_E_INTERNAL_ERROR`
(0x80090304) during the handshake, Schannel's usual answer to a server
key exchange it refuses (typically DHE with a group below Windows'
minimum, or a key too short); only a system-wide Schannel change
(administrator, registry) would accept it, which LanRing does not touch.
The 12152 endpoint completes TLS and then closes without any HTTP
response ("Empty reply from server"), and the fourth did not accept a
TCP connection within 4 s this time. So nothing fixable remains on the
client side; the retries cost 5–25 ms per failing device and stay
within the 2 s title budget.

### Idle cost

The window at rest must cost no CPU (SPEC.md §4.2 "no repaint at
rest"). The GUI's real-network run measured the process's CPU time
(`process::cpu_time`, `GetProcessTimes`) over a 6 s rest after a scan:
47 ms, all of it from two worker threads of the backend that keep
polling: the UDP receive thread (`select` every 20 ms, or a 5 ms sleep
while no socket has sent) and the DNS timer (every 25 ms while the
resolver exists). Now:

* `UdpEndpoint`: while no socket has sent, the thread parks (≤ 500 ms)
  and a socket's first send unparks it; after 2 s without a datagram
  (or a new socket) `select` waits 100 ms instead of 20 ms. A drop
  (`stop` unparks) still joins within ~100 ms.
* `PtrResolver`: the timer thread parks (≤ 1 s) while no query is
  pending; a new query and `stop` unpark it.

The same rest then measured 0 ms over 10 s (below the 15.6 ms
resolution of the counter), with 1 frame drawn (the harness's wake-up).

### Host tests

* `scripts/winrun.sh` forwards every `LANRING_*` variable through
  `WSLENV` (a test opted in from WSL used to run as skipped on Windows,
  silently), retries the copy of the exe for a moment, and names an exe
  that exits non-zero.
* Every network test that is skipped prints `SKIP <test>: <why>` straight
  to stderr, past the test harness's output capture.
* **Local dev exclude list.** `LANRING_EXCLUDE` names the hosts of your
  own network that must receive nothing from a dev tool or test: IPv4
  addresses, CIDR networks and ranges in the `--exclude` syntax
  (`192.0.2.10,192.0.2.64/28`), no MACs. It lives in your environment
  only and is never committed. Everything that sends to a LAN address
  requires it (set and non-empty) and skips or refuses every listed
  address: the `LANRING_NET_TESTS=lan` tests (gateway echo, dead-address
  timeouts, the DNS PTR to the LAN's server), `probe_bench ping`,
  `sendarp`, `watch-neighbor` and `resolve` for non-loopback addresses,
  and `net_probe https-titles`. Loopback / own-address code honors it
  when set (a listed own address is refused). One parser for all of
  them: `tests/common/dev_exclude.rs` (included by path; `lanring-core`
  is a dev-dependency for its range parser).
* `a1_neighbors` once exited with code 1 and no output in M2. Not
  reproduced: 20 runs in a row, all exit 0 with 3 passed (1.0–1.4 s).
  The suspicion is the runner (the copy of a freshly built exe), not the
  test; `winrun.sh` now retries the copy and reports a non-zero exit.
  M4 review: seen once more, on `lanring-engine`'s `store_io` (a test
  without any network use): exit 1 and no test output, with WSL's own
  `UtilAcceptVsock: accept4 failed 110` on stderr just before, i.e. the
  WSL interop connection to the Windows process timed out and the exe
  never ran. The next 3 runs passed. Such a failure is the runner's;
  rerun the target (`winrun.sh` does not retry a run on its own: a
  network test must not be sent twice behind the author's back).

## M5

`neighbors::resolve_entry(if_index, ip)` wraps `ResolveIpNetEntry2`
(flush the entry, resolve it again, return the row); it blocks until
the host answers ARP or resolution fails. The scan pipeline does not use
it. `probe_bench resolve <if_index>` measures it against the natural
path (SPEC.md §7 item 8): it targets only hosts already cached as
`Stale` on the interface's own /24 (never this PC, never an address on
`LANRING_EXCLUDE`, which it requires), sends each one echo, adds `ResolveIpNetEntry2` for every other one and polls
the table every 50 ms. Results (aggregates in `crates/engine/README.md`,
"M5 measurements"): no admin needed; a live entry is `Reachable` within
0.05–0.42 s instead of 4.7–4.9 s; a host that has left blocks the call
3.2 s and fails with error 67. No `Delay` row was seen: Windows 11
reports the wait after a used `Stale` entry as `Probe`.

`GetIpNetTable2` with 306 rows (item 10 at the real row count, passive):
2.2 ms per snapshot on average, p95 2.7 ms, max 3.5 ms.
