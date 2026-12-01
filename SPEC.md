# LanRing: design specification

LanRing is a minimal, very fast LAN IP scanner for Windows 10/11: one
portable exe, no installer, no Java, no administrator rights. It draws the
scanned subnet as a ring (one segment per address, clockwise from 12
o'clock) next to a host table. It is a sibling of
[RingScan](https://github.com/dimanester/ringscan) and reuses its build,
release, theme, i18n, test harness and drawing code.

This document is the original design and the cross-crate contract. Each
crate's README records deviations, measurements and design notes found
during implementation. Placeholder numbers marked **(measure)** are
starting values to be confirmed on a real Windows host (see §7).

M1 deltas: where the M1 implementation deliberately differs from the
original design, or a measurement contradicts it, the section carries a
short **M1:** note. The measurements themselves are in
`crates/win/README.md` (M1 gate summary). Later milestones add **M2:**,
**M3:** and **M4:** notes the same way; the GUI's (M3, M4) are in §1.4,
§4 and §7, its measurements and harness in `crates/app/README.md`.

## 1. Repository layout

```
Cargo.toml            workspace; profiles as RingScan (lto thin, strip, panic=abort)
rust-toolchain.toml   Rust 1.100.0 + x86_64-pc-windows-gnu
.cargo/config.toml    mingw linker, +crt-static, runner scripts/winrun.sh
scripts/winrun.sh     runs exes on the Windows host; LANRING_WIN_FIXED=1 = stable path
scripts/check-exe-imports.sh   exe may import only system DLLs
scripts/check-net-rules.sh     no listen()/bind(), URL allowlist
scripts/release-notes.sh       CHANGELOG section + download notes
.github/workflows/{ci,release}.yml
crates/core    lanring-core    platform-independent, #![forbid(unsafe_code)]
crates/win     lanring-win     Windows primitives (portable surface, Windows body)
crates/engine  lanring-engine  scan pipeline, Backend (Win + Sim), CLI, bin lanring-cli
crates/app     lanring         GUI (eframe/egui 0.37, wgpu DX12)
```

Dependencies stay minimal: `windows-sys 0.61.2`, `serde`/`serde_json`, the
eframe stack, `png` (build), `qrcodegen` (Support dialog), `rfd` (save
dialog). No tokio, no socket2, no TLS crate. Rationale: the real
asynchrony is in the kernel (ICMP APCs, `DnsQueryEx` callbacks,
non-blocking sockets with `select`), which tokio/mio would not cover, and
RingScan sets the plain-threads precedent. HTTPS uses WinHTTP (system
Schannel).

### 1.1 core (`lanring-core`)

| module | content |
|---|---|
| `addr` | `Ipv4Net { addr, prefix }`; `RangeSpec` parses CIDR, `a.b.c.d-e`, `a.b.c.d-w.x.y.z`, a single IP; `hosts()` drops network and broadcast of the *real* prefix only (`.0`/`.255` inside a /22 are hosts); `batches_24()`; `Scope::{Private, Cgnat, LinkLocal, Loopback, Multicast, Public, Reserved}`. **M1:** `/0` and `0.0.0.0-255.255.255.255` are refused at parse time; size caps stay with the engine, which gets `Scope::is_refused()` / `needs_confirmation()` and a range-level `scope()`. Reserved = 0/8, 192.0.0/24, the RFC 5737 blocks, 198.18/15, 240/4. |
| `mac` | `Mac([u8; 6])`: parse (`:`, `-`, `.`, none), format, `is_local_admin()` (bit 0x02), `is_multicast()`, `is_null_or_bcast()`. |
| `oui` + `data/oui.bin` | `vendor(mac) -> Option<&'static str>`: MA-S, then MA-M, then MA-L; binary search over little-endian slices validated once in a `OnceLock` (a corrupt table gives `None`, never a panic); IEEE "Private" entries give `None`; `short_vendor()` strips Inc./Co., Ltd./GmbH/Corporation… **M1:** blocks registered to "IEEE Registration Authority" (subdivided into MA-M/MA-S) also give `None`, as do locally administered, multicast, zero and broadcast MACs; `table()` and `data_date()` are exposed for the About box. |
| `examples/gen_oui.rs` | maintainer tool: reads the IEEE CSVs (own RFC 4180 reader: quotes, BOM, CRLF), writes `data/oui.bin` (magic `OUI1`; `[u32]` 24-bit prefixes + `[u16]` name indices, `[u32]` 28-bit, `[u64]` 36-bit, `[u32]` name offsets, UTF-8 name blob) and `data/OUI-SOURCE.md` (download date, CSV sha256, IEEE attribution). About 0.6–1 MB, committed. **M1:** 1.18 MB with the 2026-11 data (40,562 MA-L, 6,704 MA-M, 7,306 MA-S prefixes, 30,953 names; the name blob is ~0.7 MB and stays uncompressed, "unmodified in compact form"). The header also has a version, a date and the blob length; the layout is documented in `gen_oui.rs`. |
| `host` | `Host`, `HostState`, `AliveBy`, `Names`, `PortInfo`, `HttpInfo`, `UpnpInfo`, merge rules (§2.3). **M1:** also `Host::merge_nbstat(&NbStat)`, `UpnpInfo: From<DeviceDesc>` and `mark_shared_macs(&mut [Host])`. |
| `classify` | `DeviceKind` heuristics (§4.6). |
| `text` | `sanitize_name(s, max_chars)`: strips C0/C1 controls, bidi overrides (U+202A–202E, U+2066–2069), zero-width characters; collapses whitespace; caps length. |
| `proto::reader` | `Reader<'a>` cursor: `u8 / u16_be / u32_be / take(n) -> Option`; the only way parsers touch bytes. |
| `proto::nbstat` | 50-byte NBSTAT request; response parser (NUM_NAMES ≤ 255 and bounded by the buffer; 18-byte entries; suffix 0x00 unique = host name, 0x00 group = workgroup, 0x20 = server; UNIT_ID). |
| `proto::dns` | mDNS reverse query `d.c.b.a.in-addr.arpa` PTR, class 0x8001 (QU); `_services._dns-sd._udp.local` PTR query; response parser with compression (pointer strictly backward, ≤ 16 jumps, name ≤ 255, label ≤ 63). |
| `proto::ssdp` | M-SEARCH (`ST: ssdp:all`, `MX: 1`; **M1:** `msearch(Some(addr))` builds the unicast form without `MX`); response header parser (≤ 50 lines, ≤ 4 KiB); `validate_location(url, src_ip, onlink)` (§3); device XML: friendlyName, manufacturer, modelName, modelNumber, deviceType (case-insensitive tags, optional ns prefix, entity decode). |
| `proto::wsd` | optional: WS-Discovery Probe and ProbeMatches `Types`. **M1:** not implemented (deferred). |
| `proto::http` | HTTP/1.0 GET builder (**M1:** `Accept: text/html`, byte-identical to `lanring-win::http::request_bytes`); response head parser; chunked decoder; `title()` (first 64 KiB; `<title`…`</title`; raw ≤ 512 B; entities; UTF-8, else Windows-1252; ≤ 120 chars); `Server` and `Location` capture. |
| `proto::wol` | magic packet: 6 × 0xFF + 16 × MAC (102 bytes). |
| `ports` | default list `21,22,23,53,80,135,139,443,445,548,554,631,3389,5000,5357,5900,8080,8443,9100,62078`; `service_name(port)`; `ServiceClass::{Web, Remote, Files, Other}`; list parser (`22,80,8000-8010`, ≤ 1024 ports). |
| `export` | CSV (RFC 4180; a cell starting with `= + - @ \t \r` gets a `'` prefix against formula injection; **M1:** also the fullwidth `＝ ＋ － ＠`; **M5:** also every `;`-separated part, since Excel with a `;` list separator splits there) and JSON (`schema: 1`, stable keys). **M1:** CSV has 23 fixed columns with ISO 8601 UTC times; `file_name()` builds the default export name. |
| `known` | `KnownStore`: identity, matching, merge after a scan, new-device logic, caps and pruning, `migrate()` / `sanitize()` (§5). |
| `synth` | RingScan's SplitMix64 `Rng`; `demo_network(seed, wide)` → adapter info plus ~38 hosts on 192.168.77.0/24 (or a /22 for `wide`) with synthetic MACs (real vendor OUI + random NIC bytes, or locally administered), names, services, titles, latencies, first-seen dates. Never real data. **M1:** also `demo_known_store()` (an in-memory baseline with custom names and two offline devices) and per-host `HostProfile`s that the simulator answers from. |
| `format` | from RingScan (`count`, `percent`, `Lang`, uk plurals) + `latency_ms()`, `ago()`. **M1:** also `utc_iso()`. |

### 1.2 win (`lanring-win`): raw I/O, no protocol meaning

| module | origin | content |
|---|---|---|
| `sys` | RingScan `crates/win/src/sys.rs` | `wide_z`, `owned_handle`, `hresult_error` |
| `process` | RingScan `crates/win/src/process.rs` | `is_elevated`, `relaunch_elevated`, `quote_args`, `ui_lang_ukrainian`, `disable_error_dialogs` |
| `shell` | RingScan `crates/win/src/shell.rs`, trimmed | `shell_execute`, `ensure_com`, clipboard; `open_target(&str)` (UNC `\\ip`, URLs); `spawn_console(exe, args)` (`CREATE_NEW_CONSOLE`) |
| `com` | RingScan `crates/win/src/com.rs` (`ComInit` only) | |
| `wsa` | new | `WSAStartup` once; sockets via `WSASocketW(.., WSA_FLAG_NO_HANDLE_INHERIT)` wrapped in std `OwnedSocket` / `UdpSocket` / `TcpStream` (`FromRawSocket`); options `FIONBIO`, `SO_LINGER {1,0}`, `SO_BROADCAST`, `IP_MULTICAST_IF/TTL`, `TCP_FAIL_CONNECT_ON_ICMP_ERROR`; `FdSet<const N>` (`#[repr(C)] { fd_count: u32, fd_array: [SOCKET; N] }`, N = 256). **M1:** also `TCP_MAXRTMS`, `SIO_UDP_CONNRESET` (off on every UDP socket) and `SIO_TCP_INITIAL_RTO` helpers. |
| `adapters` | new | `adapters() -> io::Result<Vec<Adapter>>`: `GetAdaptersAddresses(AF_INET, INCLUDE_GATEWAYS \| SKIP_ANYCAST \| SKIP_MULTICAST)` joined by LUID with `GetIfTable2` (InterfaceAndOperStatusFlags, AccessType, PhysicalMediumType, TunnelType); `computer_name()`. **M1:** `Adapter::metric` is the interface metric (the default route metric is 0 on ordinary adapters); extra `link_speed_bps` and helpers `is_on_link`, `is_vm_switch`, `is_routed_only`; `rank()` sorts link-local-only adapters last instead of dropping them; `computer_name()` is the DNS host name, falling back to NetBIOS. |
| `neighbors` | new | `neighbors(if_index) -> Vec<Neighbor { ip, mac: Option<Mac>, state }>` from `GetIpNetTable2(AF_INET)` + `FreeMibTable`; drops broadcast/multicast MACs and zero-length addresses. **M1:** every row is kept, with `mac: None` for multicast/broadcast/zero/unresolved ones, so the pacing rule (§2.5) can count Incomplete/Unreachable rows; consumers filter on `mac.is_some()`. `Neighbor` also carries `if_index`, `is_router`, `is_unreachable`. One snapshot of 59 rows costs ~0.37 ms. |
| `icmp` | new | `Pinger`: one alertable thread owns `IcmpCreateFile`, a slab of reply buffers (`ICMP_ECHO_REPLY` + payload 32 + 8 + `IO_STATUS_BLOCK` each) and the request channel; loop: drain the channel, `IcmpSendEcho2Ex(h, null, Some(apc), ctx, src, dst, …, timeout)` (expects `ERROR_IO_PENDING`), `SleepEx(10, TRUE)`; the APC runs `IcmpParseReplies` and sends `Echo { ip, rtt_ms, ttl, status }`; own deadline per slot; on drop: stop sending, drain alertably until every slot completed, then `IcmpCloseHandle`. Buffers never outlive pending requests. **M1:** `Pinger::new(source, max_outstanding ≤ 4096, sink)`, `ping(ip, timeout_ms, token)`, reply `EchoReply { ip, token, status: Ok/TimedOut/DestUnreachable/Other(code), rtt_ms, ttl }`; own deadline = timeout + 500 ms; `cancel_queued()` drops unsent requests (`CancelAll`); `close()` joins, `Drop` detaches; after `IcmpCloseHandle` + 1 s grace, still-pending requests are reported `TimedOut` and the slab is leaked. No outstanding limit was hit up to 4096. |
| `dns` | new | `DnsQueryEx` (v1): `DNS_TYPE_PTR`, `DNS_QUERY_STANDARD \| DNS_QUERY_NO_MULTICAST \| DNS_QUERY_BYPASS_CACHE`, `InterfaceIndex` = chosen adapter, `pDnsServerList` = the adapter's private DNS servers only, completion callback → channel; `DnsCancelQuery` at the deadline; `DnsFree(…, DnsFreeRecordList)`. **M1 (measured):** server entries need port 0 (port 53 → error 87), and `InterfaceIndex` together with a server list also fails with 87, so the resolver drops the index after the first refusal and the server list alone routes the query. `PtrResult { ip, token, name, status }`; one result per query, `cancel_all()`. |
| `udp` | new | `UdpEndpoint`: one *unbound* socket per protocol (implicit ephemeral bind on the first `sendto`), one receive thread with `select`, 9000-byte buffer, oversized datagrams dropped; delivers `(SocketAddrV4, kind, Vec<u8>)`. **M1:** `UdpReply { from, kind, bytes }`; `SIO_UDP_CONNRESET` off; more than 256 kinds is refused; `dropped()` counts oversized and non-IPv4 datagrams. |
| `tcp` | new | `TcpProber` thread: per target, socket → `WSAIoctl(SIO_TCP_INITIAL_RTO, { Rtt: 0, MaxSynRetransmissions: TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS })` (failure noted once and ignored) → `FIONBIO`, `SO_LINGER {1,0}`, `TCP_FAIL_CONNECT_ON_ICMP_ERROR` → `connect`; `select(write, except)` over `FdSet<256>`; `SO_ERROR`: `WSAECONNREFUSED` = Closed (host alive), `WSAEHOSTUNREACH`/`WSAENETUNREACH` = Unreachable; writable = Open; deadline = Filtered. No `WSAPoll` (wrong failed-connect reporting before Windows 10 2004). **M1:** also `WSAEHOSTDOWN` = Unreachable, `WSAETIMEDOUT` = Filtered; the deadline counts from `connect`; `cancel_all()`; `RtoMode::Off` for measurements. The ioctl works without admin (closed port 0.2 ms vs ~2.03 s without). |
| `http` | new | `http_get` over `std::net::TcpStream::connect_timeout` (read timeout + overall deadline, read ≤ cap); `https_get` over WinHTTP: `WINHTTP_ACCESS_TYPE_NO_PROXY`; `WINHTTP_OPTION_DISABLE_FEATURE = COOKIES \| REDIRECTS \| AUTHENTICATION \| KEEP_ALIVE`; `WINHTTP_OPTION_AUTOLOGON_POLICY = HIGH` (never send NTLM credentials); `WINHTTP_OPTION_SECURITY_FLAGS` ignore unknown CA / CN / date (LAN devices are self-signed; only a title is read, nothing is sent); `WinHttpSetTimeouts(400, 400, 1000, 1000)`; read ≤ 64 KiB. **M1:** both GETs take `(ip, port, path, connect_timeout, total, cap)` and return the same raw shape (status line + headers + CRLF + body ≤ cap). WinHTTP uses resolve 400 ms, connect = `connect_timeout`, send/receive = min(total, 1 s), `CONNECT_RETRIES = 1`, and sends HTTP/1.1 with its own Host header. Measured: its timeouts do not bound the exchange (5.5 s for a 4 s total), so it runs on a short-lived worker thread and `total` is a hard deadline (returns at total + 0–15 ms). |
| `wol` | new | `send_magic(mac, directed_bcast)`: unbound UDP, `SO_BROADCAST`, to `x.x.x.255:9`, 3 times 100 ms apart. **M1:** `send_broadcast(payload, broadcast, port, repeats ≤ 10, gap_ms ≤ 1000)`; the caller builds the packet with `core::proto::wol`. |
| `test_util` | RingScan | scratch dirs |

**M4:** `http::https_get` offers TLS 1.0–1.3 (`SECURE_PROTOCOLS`), also
ignores wrong-usage certificates, and retries within `total` (at most 5
attempts): without a client certificate after 12044, as HTTP/1.0 after
12152, and down a protocol ladder (all, 1.2 alone, 1.0 + 1.1) after a
secure-channel failure; `https_get_traced` reports each attempt with its
secure-failure flags. `process::cpu_time` (the harness's idle check).
The UDP receive thread and the DNS timer park while idle instead of
polling every 5–25 ms.

**M1:** `process`, `shell`, `com` and `test_util` arrive with the GUI
(M3/M4); M1 has `sys`, `wsa`, `adapters`, `neighbors`, `icmp`, `dns`,
`udp`, `tcp`, `http` and `wol`. All workers deliver into
`impl ReplySink<T>` (a `Sender` or the engine's bounded `SyncSender`; a
full bounded channel drops the item). While nothing is in flight, the ICMP
thread blocks on its channel instead of looping on `SleepEx`.

windows-sys features of the win crate: `Win32_Foundation`,
`Win32_Globalization`, `Win32_Security`, `Win32_System_Com`,
`Win32_System_DataExchange`, `Win32_System_Diagnostics_Debug`,
`Win32_System_IO`, `Win32_System_Memory`, `Win32_System_Ole`,
`Win32_System_SystemServices`, `Win32_System_Threading`, `Win32_UI_Shell`,
`Win32_UI_WindowsAndMessaging`, `Win32_NetworkManagement_IpHelper`,
`Win32_NetworkManagement_Ndis`, `Win32_NetworkManagement_Dns`,
`Win32_Networking_WinSock`, `Win32_Networking_WinHttp` (`GetIpNetTable2`,
`GetAdaptersAddresses` and `MIB_IPNET_ROW2` are gated on Ndis + WinSock;
`IcmpSendEcho2Ex` on `System_IO`).

**M1:** the crate enables only what M1 uses: `Win32_Foundation`,
`Win32_Globalization`, `Win32_NetworkManagement_{Dns,IpHelper,Ndis}`,
`Win32_Networking_{WinHttp,WinSock}`, `Win32_Security`, `Win32_System_IO`,
`Win32_System_Memory`, `Win32_System_SystemInformation`,
`Win32_System_Threading`. The COM/shell/UI features come with those
modules.

### 1.3 engine (`lanring-engine`, `#![forbid(unsafe_code)]`)

`backend` (trait, §2.1), `winnet` (`#[cfg(windows)]` implementation over
`lanring-win`), `sim` (virtual-time simulator over `core::synth`; drives
the tests *and* `--demo`), `pipeline` (state machine), `scan` (`ScanJob`),
`store` (known.json path and IO), `cli`, `bin/lanring-cli.rs` (console
subsystem, same `run_cli`).

### 1.4 app (`lanring`)

Copied from RingScan `crates/app/src` with renames: `console.rs`,
`widgets.rs`, `jobs.rs`, `dialogs.rs` (Confirm, Toasts), `support.rs`,
`colors.rs` (`oklch`, `mix`, `over`, `luminance`, `text_on`).
Adapted: `main.rs`, `theme.rs` (device glyphs from Segoe Fluent Icons),
`settings.rs`, `i18n.rs`, `harness.rs` + `app/scripting.rs` (probe keys
`@host:<ip>`, `@slot:<n>`, `@block:<n>`, `@center`; commands `scan
[range]`, `select <ip>`, `zoom <block>|out`, `filter <text>`, `export
<file>`, `set ports|timeout|offline …`), `platform.rs` (shell thread,
`open_url` with the https allowlist, `local_time`; LAN launchers),
`actions.rs`, `panels.rs`, `details.rs` (virtualized sortable list),
`build.rs`, the manifest, `icon_art.rs`.
New: `ring/{geometry,mesh,paint,labels,overview}.rs`, `app/ring_view.rs`,
`hosts_table.rs`, `model.rs` (`NetView`). `ring/mesh.rs` takes RingScan's
`chart.rs` pieces: `Geometry::polar/point`, `DrawArc`, `Fill`
(Solid/Stripes/Outlined), `tessellate`, `strip`, `outline_points`,
`build_mesh`, `ease`, `elide`, `rect_fits` / `place_label`,
`label_shapes`, `ZOOM_SECS`; `highlight_shapes` and `paint_center` are
re-typed to plain `(a0, a1, r0, r1, color)`.
**M3:** there is no `details.rs`; the table is `hosts_table.rs`. Also new:
`ring/scene.rs` (one block's arcs), `ring/tooltip.rs`, `app/scans.rs`
(jobs and the known store), `app/apply.rs`, `app/tests.rs` and
`ring/tests.rs` (headless whole-frame tests). The harness also has
`wait-scan`, `chip`, `colors`, `panel`, `log` and the probes `@row:<ip>`
and `@btn:<name>` (about 60 names, recorded from anywhere through
`harness::probe`). `--demo[=wide]` runs `SimBackend::demo_realtime` with
an in-memory synthetic known store; a scripted run without `--demo` has
no backend at all. `lanring-win` gained RingScan's `process`, `shell` and
`com` modules for the launchers and the save dialog.
**M4:** new `ring/layout.rs` (the Compact angle map, §4.2). `--live`
(development) gives a scripted run the real `WinBackend`, refused until
the script sets an exclude list; the harness also has `synth <range>
<hosts>` (a synthetic view, `--demo` only), `idle <sec>` (frames, CPU
time and repaint causes at rest) and `set layout compact|uniform`.

## 2. Scan pipeline

### 2.1 Backend

One orchestrator thread per scan runs a deterministic state machine.
Backend workers deliver everything through one inbound channel. Time comes
from the backend, so the simulator can run virtual time and the scheduling
is unit-tested on Linux.

```rust
pub trait Backend: Send + Sync {
    fn now_us(&self) -> u64;
    fn adapters(&self) -> io::Result<Vec<Adapter>>;
    fn submit(&self, cmd: Cmd);                         // non-blocking
    fn next(&self, deadline_us: u64) -> Option<Reply>;  // recv_timeout (Sim: jumps virtual time)
}
pub enum Cmd {
    Ping { ip, timeout_ms }, Neighbors { if_index },
    Udp { kind: UdpKind, to: SocketAddrV4, payload: Vec<u8> },
    Tcp { ip, port, timeout_ms }, Ptr { ip, servers: Vec<Ipv4Addr>, timeout_ms },
    Http { ip, port, tls: bool, path: String }, CancelAll,
}
pub enum Reply {
    Echo { ip, rtt_ms, ttl, ok }, Neighbors(Vec<Neighbor>),
    Udp { kind, from: SocketAddrV4, bytes: Vec<u8> },
    Tcp { ip, port, state: PortState, rtt_ms }, Ptr { ip, name: Option<String> },
    Http { ip, port, tls, res: Result<Vec<u8>, ErrKind> }, Note(Note),
}
```

**M1:** the win workers report richer types than `Reply` above:
`EchoReply { status }` instead of `ok` (on-link, `DestUnreachable` means
"no answer", the same as `TimedOut`; `Other(11006)` = `IP_NO_RESOURCES`
feeds `NeighborCacheFull`), `tcp::PortState` with `Error(code)`, and a
caller-chosen `token: u64` on ICMP, TCP and PTR results for matching
replies to jobs. `WinBackend` maps them; all workers write into the one
bounded inbound channel through `ReplySink`.

**M2:** the trait also has `computer_name()` (the self host's name) and
`wake()` (cancel interrupts a blocked `next`). `Cmd::Begin { if_index,
source, multicast_if }` opens every scan. `Cmd::Ping/Tcp/Ptr/Http` carry
a token (`job serial << 32 | seq`), and replies with an unknown token are
ignored. `Cmd::Ptr` has no interface index. `Cmd::Http` carries connect
/ total / cap. `Reply::Neighbors` carries `Result<Vec<Neighbor>,
ErrorKind>`. The reply types are the `lanring-win` M1 types, re-exported
by `lanring_engine::backend`.

### 2.2 Public API

```rust
pub struct ScanRequest { pub target: Target /* Auto | Adapter(Luid) | Range(RangeSpec) */, pub opts: ScanOptions }
pub struct ScanOptions {
    ports: Vec<u16>, names: bool, http: bool,
    icmp_timeout_ms: u32 /* 1000 */, tcp_timeout_ms: u32 /* 400 on-link, 800 routed */,
    sweep_ms: u32 /* 2000 */, exclude: ExcludeList, gentle: bool,
    max_hosts: u32 /* 4096 */, allow_public: bool,
}
impl ScanJob {
    fn start(b: Arc<dyn Backend>, r: ScanRequest, notify: Arc<dyn Fn() + Send + Sync>) -> Result<ScanJob, StartError>;
    fn cancel(&self); fn try_iter(&self) -> impl Iterator<Item = ScanEvent>; fn wait(self) -> ScanSummary;
}
pub enum ScanEvent {
    Started { network: NetworkInfo, range: RangeSpec, link: LinkScope /* OnLink | Routed */, batches: u32, addresses: u32 },
    HostFound(Host), HostUpdated(Host),   // full snapshots, coalesced ≤ 20 Hz per host
    Progress(Progress { phase: Phase, batch, batches, done, total, alive, elapsed_ms }), // ≤ 10 Hz
    Note(Note),  // PtrSkippedPublicDns, IcmpUnavailable(code), RtoIoctlUnavailable, NeighborCacheFull,
                 // WifiIsolationSuspected, RangeClamped, NoMulticastReplies
    Done(ScanSummary { cancelled, elapsed_ms, alive, per_source: SourceStats }),
}
pub enum Phase { Preparing, Sweep, Confirm, Names, Ports, Http, Finishing }
```

`notify` is `ctx.request_repaint` in the GUI, a no-op in the CLI.
**M2:** `ScanRequest` also has `adapter: Option<luid>` (for a range
target) and `known: Option<Arc<KnownStore>>` (its "Don't probe" flags;
`ScanSummary::offline` lists its devices that did not answer as
`OfflineKnown`). `ScanOptions` adds `dns`, `allow_public_dns`, `no_probe:
ExcludeList`, `discovery` (false = re-probe), and `tcp_timeout_ms:
Option<u32>` (None = 400 / 800). `Done(Box<ScanSummary>)`; the summary
also holds the final hosts, notes, the `NetworkIdentity` and the matched
known network. `try_iter_timed()` gives each event's backend time.
`pipeline::plan()` resolves and checks a request without sending
(`StartError::{NoAdapter, AdapterNotFound, Refused, NeedsConfirmation,
TooManyHosts { eta_ms }, TooLarge, Spawn}`). Extra notes:
`NeighborTableUnavailable`; `RangeClamped { network, scanned }`.
"Re-probe host" is a `ScanJob` over a one-address range with discovery
skipped.

### 2.3 Host model and merge rules

```rust
pub struct Host {
    ip: Ipv4Addr, mac: Option<Mac>, state: HostState /* Alive | Unconfirmed | NoResponse | OfflineKnown */,
    alive_by: u8 /* bits ARP | ICMP | TCP | UDP | SELF */, is_self: bool, is_gateway: bool,
    rtt_ms: Option<f32>, ttl: Option<u8>,
    names: Names { nbns, nbns_group, mdns, dns, ssdp }, ports: Vec<PortInfo>, http: Vec<HttpInfo>,
    upnp: Option<UpnpInfo>, mdns_services: Vec<String> /* ≤ 16 */, shared_mac: bool, kind: DeviceKind,
}
```

* Evidence only accumulates (`alive_by |= …`); `rtt` keeps the minimum
  ICMP RTT, falling back to the TCP connect RTT.
* Each name slot is set once per scan (first valid, sanitized value).
  **M1:** "first" would depend on arrival order, so when two different
  valid values arrive the smaller by `str` order wins (also for UPnP
  fields and two MACs from one source); per port Open > Closed >
  Unreachable > Filtered; TTL keeps the largest value. This keeps merging
  order-independent.
* Display name: custom > NBSTAT > mDNS (".local" stripped) > DNS PTR
  (trailing dot and the adapter's DNS suffix stripped for display) > SSDP
  friendlyName.
* MAC: ARP beats NBSTAT UNIT_ID (often zero or wrong); one MAC on several
  IPs (repeater MAC-NAT, proxy ARP) sets `shared_mac`.
* Merging is order-independent (property-tested).
* **M1:** self and gateway are the flags `is_self` / `is_gateway`, not
  `DeviceKind` variants. The engine must run `mark_shared_macs()` over all
  hosts before `classify` and `KnownStore::record_scan`, and pass
  `oui::short_vendor(oui::vendor(mac))` to `classify`.

### 2.4 Timeline of one on-link /24 batch

| t | action |
|---|---|
| 0 | Neighbor snapshot: existing Reachable/Stale/Permanent entries become candidates; add self (adapter MAC, computer name) and the gateway. **M1:** self's name must come from `computer_name()`: NBSTAT to the own IP gets no reply (measured). |
| 0–50 ms | ICMP to every host of the batch except self and excludes (≤ 256 outstanding; gentle mode paces 4 ms per packet). Multicast at t = 0 and 0.5 s: SSDP M-SEARCH and mDNS `_services._dns-sd._udp.local` (QU), from an ephemeral port. |
| every 100 ms to 2.0 s | Poll neighbors: a new `NlnsReachable` entry with a MAC → **HostFound** (ARP); an ICMP reply → Found/Updated (RTT, TTL). |
| on Found | Unicast NBSTAT (retry +600 ms) and mDNS reverse PTR QU (retry +600 ms) to `ip:137` / `ip:5353`; DNS PTR (≤ 32 concurrent, 1.5 s); unicast SSDP M-SEARCH to `ip:1900`; queue TCP ports. |
| 1.2 s | Second ICMP kick to everything not alive yet. **M1:** an address whose entry is already `Unreachable` can complete at once (`DestUnreachable` after 3 ms); that is not evidence of anything. |
| 2.0 s | Alive set published; Stale/Delay/Probe entries without a reply → `Unconfirmed`. |
| 2–7 s | Poll at 250 ms for Delay/Probe transitions (Windows waits 5 s in Delay before unicast ARP probes, so a cached ICMP-dropping host is confirmed or dropped by ~7 s); names, ports, HTTP, SSDP descriptions in parallel. |
| ≤ 10 s | Hard batch deadline: abandon outstanding work, `CancelAll`, finalize. |

Typical /24 with ~40 hosts: alive list ~2 s, most names ~3 s, ports ~4 s,
titles ~5 s, done ~7 s **(measure)**.

Concurrency and timeouts (defaults, **measure**): ICMP 256 outstanding,
1000 ms, 32-byte payload. TCP 256 sockets globally, all ports of a host at
once, 400 ms on-link / 800 ms routed. HTTP titles 8 concurrent, 400 ms
connect, 2 s total, 64 KiB, for open 80/8080/5000 (http) and 443/8443
(WinHTTP). SSDP descriptions 4 concurrent, 2 s, 64 KiB, ≤ 64 per scan, one
per (ip, LOCATION). UDP replies ≤ 8 per host per protocol; datagrams from
outside the scanned range / on-link prefix are ignored; the inbound
channel is `sync_channel(4096)` and drops UDP when full.

**M1 (measured):** the ICMP API took 4096 outstanding echoes without an
error, so 256 is a choice for the neighbor cache, not an API limit; the
ICMP timeout is an upper bound and completions can come early. With the
RTO ioctl a closed port answers in 0.2 ms, so 400 ms on-link is ample;
300 loopback probes over 256 sockets take < 0.1 s. Multicast replies
(SSDP, mDNS) all arrived within 60 ms; the 3 s window stays because
`MX: 1` allows a device up to 1 s. The end-to-end timings above are still
**(measure)** for M2.

**M2:** kick 1 also goes to hosts already alive from the
neighbor table (for RTT/TTL). On-link follow-ups start once the host's
MAC is known from the neighbor table, or at 2.0 s, so MAC excludes and
"Don't probe" by MAC apply before anything but the first echo. Hosts
published `Unconfirmed` at 2.0 s get the follow-ups too, so a TCP or
NBSTAT answer confirms them. One that turns `Unreachable` in the confirm
window gets `HostUpdated` with `NoResponse` and leaves the results.
Multicast runs once per scan (first on-link batch), and its replies are
accepted until the scan ends. Names, ports and titles of a batch run on
global queues while the next batch sweeps. The 10 s deadline abandons
one batch's work, and `CancelAll` is sent once, at the end. "Don't
probe" means ICMP only (no PTR either). Excluded or "Don't probe" DNS
servers are not asked. ICMP is capped at 1024 echoes in flight (four
routed batches); gentle mode also lowers TCP to 64 sockets and titles to
4. Simulator timings are in `crates/engine/README.md`. A `--sweep`
longer than 2 s moves the window and the deadline with it: confirm end
max(7 s, sweep + 5 s), deadline max(10 s, sweep + 8 s). A re-probe
waits for the MAC too when an exclude or "Don't probe" rule is keyed by
MAC.

### 2.5 Routed ranges, large ranges, adapters, cancellation

* **Routed batches** (range outside the adapter's on-link prefix, or a
  tunnel/PPP adapter): no neighbor table, no multicast. Alive = ICMP reply
  or a TCP result (Open or RST) on `80,443,22,445,3389` (only when ports
  are enabled and the range is ≤ /20). Names = DNS PTR + NBSTAT.
* **Larger than /24:** sequential /24 batches on-link (the client neighbor
  cache holds 256 entries); before the next batch wait until
  Incomplete + Unreachable entries of the interface drop below 64, or 3 s;
  routed: ≤ 4 batches at once. **M1:** an `Unreachable` row persists for
  12 min or more after its last request (measured), so counting all of them would make the 3 s cap end
  every wait: count `Incomplete` rows plus the `Unreachable` rows added
  since the batch started (`Incomplete` → `Unreachable` took 1.2–2.6 s).
  **M2:** "the batch" is the one that just swept: the baseline is the
  `Unreachable` set of the snapshot at its start (`pacing_count`). A
  sparse batch then always waits the full 3 s, because its own dead
  addresses are new rows, so a sparse /20 takes about 80 s, not 35 s.
  To be revisited with the item 7 measurement. A routed scan's known-store
  identity is the range itself (`net=…`), never the local gateway's.
* **Auto target:** on-link prefix /25–/22 → scan it whole; /21–/16 → the
  /24 that contains our IP, offering "Scan whole /20 (4,096 addresses,
  ~35 s)"; /31–/32 → routed mode.
* **Caps:** > 4096 addresses needs confirmation with an ETA; hard maximum
  65,536; a non-private scope always needs confirmation (GUI) or
  `--allow-public` (CLI); loopback, multicast and reserved are refused.
* **Cancel:** an atomic flag; the orchestrator sends `CancelAll`
  (`DnsCancelQuery`, sockets closed with linger 0; the ICMP thread drains
  in the background ≤ 1 s, its buffers owned by that thread) and emits
  `Done { cancelled }` at once. Rescan is a new job merged by IP; known
  hosts not seen again become `OfflineKnown`. **M1:** `CancelAll` maps to
  `Pinger::cancel_queued()`, `TcpProber::cancel_all()` and
  `PtrResolver::cancel_all()`; echoes already in flight still report. A
  dropped `Pinger` drains in the background until its longest pending
  deadline (timeout + 500 ms) plus a 1 s grace after closing the handle,
  not ≤ 1 s. **M2:** jobs on one backend are serialized: a new job
  waits until the previous one has ended (its `CancelAll` sent), so
  "Stop, then Scan" never shares the inbound stream.
* **Adapters:** rank Up, IPv4 not only 169.254, not loopback, not tunnel,
  has a gateway, lowest `Ipv4Metric`, hardware first (**M1:**
  `adapters::rank()`; link-local-only adapters sort last). Gateway-less
  Hyper-V/WSL/VirtualBox/VMware adapters go under "Other" in the picker; a
  vEthernet external switch with a gateway stays. Several IPv4 prefixes on
  one adapter → one network entry each. Remember the choice by LUID +
  subnet.

## 3. Security, robustness, privacy

* **Parsers** live in core and are pure: `fn parse(&[u8]) -> Result<T,
  ParseError>`, bytes only through `Reader`, with
  `#![deny(clippy::indexing_slicing, clippy::unwrap_used,
  clippy::expect_used)]` on `proto/*` and explicit bounds (name lengths,
  jump counts, line counts, 64 KiB bodies, NUM_NAMES vs buffer length).
* **panic = "abort"**: no `unwrap` on network data; tests run with
  overflow checks; a panic hook writes `%TEMP%\lanring-crash.txt` (local
  only) before the abort.
* **Fuzz-lite in CI:** `core/tests/robustness.rs`, 200k Rng-driven
  mutations per parser (bit flips, truncation, lying length fields,
  pointer loops, huge NUM_NAMES): no panic, bounded output. **M1:** also
  pathological 64 KiB inputs per parser with a time bound (catches
  quadratic scans; the SSDP description parser was fixed from 5 s to
  0.02 s), known.json and user-text mutations; `LANRING_FUZZ_SCALE`
  multiplies the counts. The whole suite runs in ~0.5 s.
* **Outbound requests:** SSDP `LOCATION` only through
  `validate_location`: `http://<IPv4 literal == responder>[:port]/path`,
  private and on-link, no userinfo, no IPv6, path ≤ 512 printable ASCII; no
  redirects (3xx recorded, not followed). HTTP titles only to scanned hosts
  with that port open; fixed request; no cookies, no auth. WinHTTP as in
  §1.2.
* **Display:** every network string goes through `sanitize_name` (no RTL
  overrides spoofing an IP); egui renders plain text; tooltips name the
  source of each name.
* **Launchers** build argv only from a validated `Ipv4Addr` / `u16`:
  `mstsc.exe /v:<ip>`; `ssh.exe <ip>` and `ping.exe -t <ip>` in a new
  console; ShellExecute `\\<ip>`; ShellExecute `http(s)://<ip>[:port]/`
  via `platform::open_lan_url(ip, port, tls)` (the https-only `open_url`
  stays for Support links).
* **Privacy:** no internet requests, no telemetry; the OUI table is
  offline; DNS PTR goes only to the adapter's DNS servers and only when
  they are private or link-local (else Note `PtrSkippedPublicDns` and a
  setting to allow it); SSDP, mDNS and HTTP only to private on-link IPs.
* **Sensitive hosts:** `ExcludeList` (IP, CIDR, MAC) in settings and
  `--exclude`: nothing at all is sent to an excluded host; it may still
  appear passively from the neighbor cache, marked "not probed". A
  per-device "Don't probe" flag keeps discovery but skips UDP/TCP/HTTP. A
  "Probe ports automatically" setting. **M2:** the network and broadcast
  addresses of the adapter's own prefix are always treated as excluded,
  even when the typed range lists them (an echo to the broadcast address
  would reach every host on the link). **M4:** in the GUI the list also
  covers what the user starts from the host menu: "Probe again",
  Wake-on-LAN (the host's MAC, listed by MAC or by its address) and the
  launchers are refused with a toast for an excluded host (and for every
  host while the list does not parse), and the GUI gives each scan's list
  to `WinBackend::set_exclude` as the CLI does.
* **Firewall:** never `listen()`, never bind a fixed port (137, 1900,
  3702, 5353, …), ephemeral sockets only, collect multicast replies within
  3 s. `scripts/check-net-rules.sh` enforces the code side in CI.
  **M1 (measured, Private profile, standard user):** no rule and no
  dialog for unbound UDP + `sendto`, bind `0.0.0.0:0`, bind `<own IP>:0`,
  TCP connect, WinHTTP, multicast with `IP_MULTICAST_IF`, or a loopback
  test listener. Unbound sockets stay the rule; the Public profile is
  untested.
* **Repo hygiene:** `known.json` lives only in `%APPDATA%`; dev output in
  `%TEMP%\lanring-dev`; `/shots/` and `/measure/` are git-ignored;
  screenshots in the repo come from `--demo` only; test fixtures are
  synthetic or anonymized (MAC, IP and name bytes rewritten).
* **M5 audit:** every `unsafe` block (only in `crates/win` and the app's
  `console` / `platform` / `main`) has a `SAFETY` comment, checked with
  `clippy::undocumented_unsafe_blocks` on the Windows target. Fixed: an
  ICMP slot whose send failed synchronously is held until the next
  alertable wait (a stray APC can no longer complete a reused slot); the
  CSV guard also covers every `;` part; console handle checks clear the
  last error first. New fuzz-lite: CSV cells, WinHTTP header narrowing,
  exclude-list parsing. `SECURITY.md` is the user-facing summary (what
  LanRing sends, trust model); the README's "What LanRing sends" (M6) is
  built from it.

## 4. GUI

### 4.1 Layout

Default window 1360×840, minimum 820×560.

* **Toolbar:** range field + adapter chip, Scan/Stop, search, color mode
  (Type | State), Export, settings gear.
* **Left panel** (232 pt, collapsible): network card (adapter + medium
  icon, IPv4/prefix, own MAC, gateway IP + vendor + MAC, DNS, scope pill
  Private / CGNAT / ⚠ Public), adapter picker, known networks, state chips
  All / Online / New (n, "Mark all known") / Offline, legend, ♥ Support.
* **Center:** the ring map. **Right:** host table (default 600 pt, min
  420, collapsible).
* **Status bar** (30 pt): phase and progress ("Discovering… 1.2 s",
  "Probing ports 412/800", "Done in 6.4 s"), "37 online · 3 new · 214 no
  response", a warnings icon with the Notes, panel toggles.

**M3:** the table's minimum is 360 pt (420 left the ring ~100 pt at the
820 pt minimum window). The adapter picker is the toolbar chip next to the
range field, not a left-panel entry; the left panel is card, state chips,
legend, known networks, ♥ Support (everything above Support scrolls, cut
edges fade). Below 1000 pt the range field narrows and Export is
icon-only. While a search or a chip filters rows the status bar shows
"Showing 3 of 39".

### 4.2 Ring of one block

The block maps to the full circle; slot = TAU / len. For a /24, slot i =
last octet i (1.40625°), from 12 o'clock clockwise (.255 and .0 meet at
the top). R = min(w, h) / 2 − 12.

| band | radii | content |
|---|---|---|
| center disc | 0–0.30R | subnet, big "37 online", "3 new · 2 offline"; while scanning "Scanning… 62% · 1.4 s"; "zoom out" hint in overview |
| quarter labels | 0.315R | dim ".0 .64 .128 .192" |
| latency | 0.33–0.41R | green < 5 ms → 20 → 50 → red > 100 ms (oklch ramp); gray = ARP only |
| state (main) | 0.43–0.66R | alive = DeviceKind color (12 fixed oklch hues) or State mode; Unconfirmed = stripes; OfflineKnown = outline at its last IP; empty = faint track (alpha ≈ 0.06); self and gateway get distinct colors and a marker; new = accent dot outside the band |
| services | 4 sub-rings, 0.68–0.78R | Web (80/443/8080/8443/5000), Remote (22/23/3389/5900), Files (21/139/445/548), Other (53/135/554/631/9100/5357/62078); lit cell = class open |
| names | 0.80–1.0R | radial labels (upright on the left half) for alive hosts; greedy by priority (selected, gateway, new, custom, named); min separation (font height + 2) / r; fallback ".23"; off when R < 200 |

Hit test is O(1): `geometry.polar(pos)` → (r, angle) → slot `floor(angle
/ slot)`, band by r → `RingHit::{Center, Slot(n), Block(n), None}`. The
mesh (~2k arcs) is cached by (model serial, geometry, dark). Per-frame
overlays: hover/selection highlight; radar sweep while scanning (32-triangle
fan, alpha falloff, 0.8 rev/s, fades over 0.3 s on Done, off when Windows
animations are off); a 0.35 s "ping-in" pulse on HostFound. No repaint at
rest.

**M3:** the disc is 0.28R and the quarter labels sit at 0.305R (0.30R
left the labels no room). R is also capped so a name at 3 or 9 o'clock
keeps 56 pt (never below the R = 200 name threshold). The hit result is
`RingHit::{Center, Host(ip), Empty(ip), Block(n), None}`. The mesh cache
key also has the theme, color mode and filter. A lone host reaches 30 %
into free neighbouring slots so it reads as a bar; a lit service cell is
a softer copy of the host's color.

**M4:** "slot = TAU / len" is the *Uniform* ring layout. The default is
*Compact* (Settings › Ring layout, persisted, settings version 2): the
address order stays, but every slot that draws a cell gets the same angle
(at most 10°) and a run of L empty addresses shrinks to `min(L, 1 +
0.2·L)` uniform slots, so a /24's ~40 hosts read as segments (~6° each on
the demo) instead of 1.4° strokes. The quarter labels, the latency and
service cells, names, highlights and pulses follow the same angle map;
the hit test is a binary search over its precomputed slot edges (O(log
n)); a run of empty addresses hovers as one gap ("192.168.77.64 – .73 ·
no response · 10 addresses"). Layout changes (the setting, hosts found
during a scan) move the slot edges over 0.32 s with the zoom's ease; a
zoom opens the block from uniform to its layout. The overview stays
uniform.

### 4.3 Interaction

* **Hover:** tooltip `Area`: IP; name + source; MAC + vendor (or
  "private/randomized address"); kind; latency/TTL; evidence (ARP / ICMP /
  TCP); services; HTTP titles; first/last seen; New. Empty slot: "no
  response" (+ "known device X, last seen …").
* **Click** selects and syncs the table (scroll to row); **double-click**
  runs the default action (open the web UI when there is one).
* **Context menu** (RingScan's `item()` helper): Open in browser (submenu
  per web port) · Remote Desktop (3389) · SSH (22) · Open shares (`\\ip`)
  · Ping · Wake-on-LAN (MAC known) · Rename… · Copy IP / MAC / Name / row ·
  Re-probe · Don't probe · Mark as known · Forget.

### 4.4 Ranges larger than /24 (overview)

Inner ring: one arc per /24 block, shaded by alive count, labeled
"x.y.3.0/24" when it fits; outer ring: alive hosts as slivers (≥ 1 px) in
kind colors, so a /16 draws at most the alive count. Clicking a block
zooms in (block span → full circle, angle map `lerp(a, Z(a), ease(p))`,
radii interpolated, 0.22 s, labels hidden while animating); the center
zooms out; breadcrumb "10.0.0.0/20 › 10.0.3.0/24".
**M3:** the overview bands are 0.33–0.62R (blocks) and 0.65–0.90R
(slivers, ≥ 1.2 pt): the overview has no names and takes their room. Empty blocks
narrower than 3 pt (a /16) merge into one arc. A zoom also scrolls the
table to the block's first host. The breadcrumb is in the toolbar when it
fits; the disc keeps an "⌃ Overview" arrow either way.

### 4.5 Host table and settings

* **Table:** virtualized `show_rows`, row height 26, sticky sortable
  header, column visibility via header context menu (persisted). Columns:
  State (dot + kind icon + New pill) · IP (u32 sort) · Name · Custom name
  (inline edit, F2) · MAC · Vendor (short) · Latency · Services (chips) ·
  First seen (hidden by default) · Last seen. Filter matches IP prefix,
  name, MAC (any separators), vendor, service, title; chips combine with
  it. Hover syncs both ways with the ring. Keys: ↑/↓, Enter, F2, Ctrl+C
  (IP), F5 (rescan), Esc (cancel scan / clear selection), Ctrl+F.
* **Settings popup:** language, theme, port list (validated, Reset),
  probe ports automatically, resolve names, allow PTR to non-LAN DNS,
  ICMP/TCP timeouts (200–2000 ms), sweep window, gentle mode, show offline
  known devices, flag new devices, scan on start (never for non-private
  ranges), exclude list, Support, About (version, OUI data date, IEEE
  attribution, licenses). No "Run as administrator" unless measurements
  show it helps. **M3:** scan on start never runs in `--demo` or a
  scripted run; demo and scripted runs only record launchers and links.
  **M4:** nor on the very first launch (no settings saved yet), so the
  exclude list can be set before anything is sent. A scripted run gets
  the real backend only with `--live` (development), and then scans only
  once the script has set an exclude list.
* **Export:** `rfd` save dialog on a thread (CSV or JSON; default name
  `lanring-192.168.77.0-24-2026-11-28.csv`); the harness `export` command
  writes to `%TEMP%` instead.

### 4.6 Device kind

In order: self / gateway; UPnP deviceType (InternetGatewayDevice →
Router, MediaRenderer → TV/Speaker, Printer); mDNS services (`_ipp`,
`_printer` → Printer; `_googlecast` → TV; `_airplay`, `_raop` → Media;
`_hap` → IoT; `_smb` → NAS/PC; `_companion-link` → Apple); ports (9100 /
631 → Printer, 554 → Camera, 62078 → Phone, 548 / 5000 → NAS, 3389 / 135
/ 445 / 5357 → Computer, only 22 → Server); vendor (Raspberry Pi → SBC,
Espressif / Tuya → IoT, HP / Brother / Epson / Canon → Printer, Sony /
Nintendo → Console); TTL 128 → Windows hint; else Unknown.

**M1 extensions:** UPnP WANDevice / WLANAccessPoint → Router,
DigitalSecurityCamera → Camera, MediaServer from a NAS vendor → NAS;
MediaRenderer / `_airplay` / `_raop` → Speaker when a name or the vendor
says speaker (Sonos); a name-hint step (iPhone, iPad, Android, Galaxy,
Pixel, MacBook, `DESKTOP-`, `LAPTOP-`) before `_companion-link`; `_smb` →
NAS only for a NAS vendor or with 5000/5001 open, else Computer; vendors
Synology / QNAP → NAS, Hikvision / Dahua / Reolink → Camera, Apple →
Apple; TTL 128 → Computer. Ports come before the vendor, so a Raspberry
Pi with only port 22 open is a Server.
**M4:** `_airplay` / `_raop` yield to the name hints (a Mac is an AirPlay
receiver: a real MacBook was "Media").

## 5. Persistence

* **Settings:** eframe persistence, app id `LanRing` →
  `%APPDATA%\LanRing\data\app.ron`, RingScan's pattern (`version`,
  `migrate`, `sanitize`, `#[serde(default)]`); scripted runs use
  `%TEMP%\lanring-dev\script-state.ron`.
* **Known store:** `%APPDATA%\LanRing\data\known.json` (override
  `LANRING_DATA_DIR` for tests); atomic write (temp + rename) after each
  completed scan and on rename/forget; before writing re-read, merge,
  write (CLI `--remember` and the GUI coexist); a corrupt file is renamed
  to `known.json.bad-<ts>` with a toast. Demo uses an in-memory synthetic
  store; scripted runs use `%TEMP%`.

```rust
struct KnownStore { version: u32 /* 1 */, networks: Vec<KnownNetwork> /* ≤ 64, LRU by last_scan */ }
struct KnownNetwork { id: String /* "gw=<mac>|<subnet>" */, label: Option<String>, subnet: Ipv4Net,
    gateway_ip: Option<Ipv4Addr>, gateway_mac: Option<Mac>, first_seen: i64, last_scan: i64, scans: u32,
    devices: Vec<KnownDevice> /* ≤ 4096, prune unnamed first, then oldest last_seen */ }
struct KnownDevice { key: DeviceKey /* Mac | MacIp (shared MAC) | Ip (no MAC, routed) */, mac: Option<Mac>,
    last_ip: Ipv4Addr, ips: Vec<Ipv4Addr> /* ≤ 4 */, custom_name: Option<String>, last_name: Option<String>,
    kind: DeviceKind, first_seen: i64, last_seen: i64, seen_count: u32, acknowledged: bool, no_probe: bool }
```

* **Network identity:** gateway MAC + subnet; else gateway IP + subnet +
  DNS suffix; else subnet only (weak). Same gateway MAC with another
  subnet updates the subnet; another gateway MAC on the same subnet is a
  new network.
* **Device key:** the MAC, including locally administered ones (private
  Wi-Fi addresses are stable per network on modern Android/iOS/Windows;
  flagged "private address"); shared MAC → `MacIp`; no MAC → `Ip`.
* **New:** the first completed scan of a network is the baseline
  (everything acknowledged); afterwards a device stays "new" until
  acknowledged ("Mark as known", "Mark all known").
* **Times:** unix seconds, shown via `platform::local_time`; the demo uses
  a fixed `DEMO_NOW`.
* **M1, two writers:** `KnownStore` keeps an unserialized edit journal
  (rename, label, forget, mark known per device, re-key) that
  `merge_from_disk()` replays onto the re-read file; the engine calls
  `clear_pending()` after each successful write. A custom name or label
  set by another writer wins over this process's stale copy unless this
  process edited it. The network id is computed from the merged stored
  identity, so a scan without the gateway MAC never downgrades it.
  **M2:** the re-read, merge and rename run under `known.json.lock`
  (`create_new`; stale after 30 s; after 3 s the save goes ahead
  unlocked), so two writers saving at once take turns.
* **M1, loading:** `migrate()` treats a file without `version` as v0 (a
  prototype layout); a newer version is refused (`LoadError::TooNew`); a
  malformed network or device is skipped, not fatal.

## 6. CLI

`lanring.exe --cli [TARGET] [opts]` (attaches a console, `console.rs`)
and `lanring-cli.exe` (console subsystem, same `run_cli`).

* TARGET: omitted = auto; CIDR, range or single IP. `--adapter
  <name|index>`.
* Output: `--json` | `--csv` (default: a human table).
* Probing: `--ports <list|default|none>`, `--no-ports`, `--timeout <ms>`
  (TCP; ICMP = max(timeout, 1000)), `--sweep <ms>`, `--no-names`,
  `--no-http`, `--no-dns`, `--exclude <ip|cidr|mac,…>`, `--gentle`.
* Safety: `--allow-public`, `--max-hosts <N>` (default 4096, max 65536).
* Known store: `--all` (include no-response addresses), `--known` (join
  with the store, read-only), `--remember` (also update it).
* Other: `--wake <MAC> [--broadcast <ip>]`, `--list-adapters`,
  `--progress` (stderr; default on a terminal), `--version`, `-h`.
* Parsing as RingScan's `cli.rs` (`--opt value` and `--opt=value`).
  Ctrl+C (`SetConsoleCtrlHandler`) cancels and prints partial results with
  `"cancelled": true`.
* Exit codes: 0 completed; 1 could not run (no adapter, ICMP handle
  failure); 2 usage; 3 refused by a safety rule (public range, too many
  hosts); 130 interrupted.
* JSON: `{schema: 1, tool, started, elapsed_ms, network {adapter, ip,
  prefix, gateway, dns}, range, link, notes[], hosts[{ip, mac,
  mac_private, vendor, name, names {custom, nbns, mdns, dns, ssdp}, kind,
  state, alive_by[], rtt_ms, ttl, ports[{port, service, state}],
  http[{port, tls, status, title, server}], upnp {…}, first_seen,
  last_seen, new}]}`. CSV: fixed header, ports joined as `22;80;443`.
**M1:** the JSON also has `cancelled`, `names.workgroup`,
`mdns_services`, `self`, `gateway` and `shared_mac`; times are ISO 8601
UTC in CSV.
**M2:** extra flags `--no-progress`, `--allow-public-dns` and `--trace`
(every event with its time plus the backend counters on stderr, for
measurements); `--no-names` also turns PTR off; `--remember` implies
`--known`. Exit code 1 also when ICMP was unavailable (results still
printed). The first Ctrl+C cancels, a second one ends the process.
`run_cli` also gives `--exclude` to `WinBackend::set_exclude`, a second
rail below the pipeline's guard. Details in `crates/engine/README.md`.
**M4:** a `--remember` whose save of known.json fails exits 1 (the
results are still printed).

## 7. Tests and measurements

* **Linux (CI):** core (addr tables incl. /31, /32, /0 refused, interior
  .0/.255 in a /22, batches, scopes; mac; OUI generator round trip on a
  small CSV fixture with quoted commas / BOM / CRLF and lookups such as
  B8:27:EB and D8:3A:DD → Raspberry Pi, MA-S precedence, "Private";
  golden NBSTAT request and WoL packet; parser fixtures (synthetic or
  anonymized); malicious SSDP LOCATIONs; HTTP title edge cases; merge
  property tests; classify; CSV injection guard; JSON schema snapshot;
  known-store identity / new / prune / migrate; synth determinism;
  robustness fuzz-lite). Engine on `SimBackend` with virtual time (alive
  set at 2.0 s, second kick, Delay→Probe confirmation, /22 batch pacing,
  routed mode, excludes honored (assert no `Cmd` to an excluded IP),
  cancellation, event coalescing, caps and refusals, CLI parsing and exit
  codes). App (slot↔angle and hit test, overview zoom map, table sort and
  filter, uk plurals, settings migrate, launcher argv, harness parsing).
* **Windows host** (`cargo test --target x86_64-pc-windows-gnu`; network
  tests opt-in with `LANRING_NET_TESTS=1` for loopback / own IP and
  `=lan` for gateway tests; always with `LANRING_WIN_FIXED=1`): adapters
  vs `Get-NetIPConfiguration`; neighbors vs `Get-NetNeighbor`; ICMP to
  127.0.0.1 and an outstanding-cap test on 127.0.0.2…; TCP closed port on
  127.0.0.1 (RST timing with and without the RTO ioctl), open port via a
  `127.0.0.1:0` test listener (marked `net-rules: allow`), 256-socket
  `FdSet`; NBSTAT to the own IP returns `%COMPUTERNAME%` (**M1:** it gets
no reply, NetBT does not answer itself; the test records that); DnsQueryEx and
  cancel; WoL with the synthetic MAC 02:00:00:00:00:01 (`=lan`); last:
  firewall rules whose program path contains `lanring` counted before and
  after (read-only `Get-NetFirewallApplicationFilter`) must not change.
* **GUI:** scripted runs on `--demo` (the real pipeline over
  `SimBackend`): EN/UK × light/dark, tooltip, context menu, table sort and
  filter, `--demo=wide` overview and zoom, settings, Support, JSON-log
  assertions. Only these screenshots go into `docs/screenshots`.
  **M3:** the gate set lives in the git-ignored `shots/m3/` until M6
  picks the README ones; how to take them is in `crates/app/README.md`.
  **M6:** the README shows four fresh `--demo` shots in
  `docs/screenshots/` (main EN light, a host tooltip dark, the host menu,
  the `--demo=wide` overview dark).
* **Real LAN** (the author's machine; raw output in git-ignored
  `measure/`, only aggregate numbers in `crates/engine/README.md`): every
  run passes the hosts the author asked not to probe in `--exclude` (ask
  the author for the exact list before the first port-probing run). First `--cli --json --no-ports` × 5
  (time to alive set and total, alive count vs `Get-NetNeighbor`, name
  coverage per source), then one run with ports.
* **Unverified items to measure (M1 gate first):**
  1. max outstanding `IcmpSendEcho2Ex` with APC (256 / 512 / 1024) and the
     error when exceeded;
  2. whether the IPv4 async timeout is honored;
  3. `SIO_TCP_INITIAL_RTO` without admin; RST latency with/without it;
     fallback `TCP_MAXRTMS`;
  4. firewall prompt or rule creation for (a) unbound UDP + `sendto`, (b)
     bind `0.0.0.0:0`, (c) bind `adapterIP:0`, multicast send with
     `IP_MULTICAST_IF`, WinHTTP;
  5. unicast replies to multicast within 3 s (Private vs Public profile);
  6. mDNS reverse PTR answers from Apple, Windows 10/11, Android, avahi,
     Chromecast;
  7. neighbor cache at 256 entries on /23–/22 sweeps;
  8. Stale → Delay → Probe timing on Windows 11, and whether
     `ResolveIpNetEntry2` on Delay entries is worth it;
  9. `SendARP` duration for a dead host;
  10. `GetIpNetTable2` cost with 300+ rows every 100 ms;
  11. ICMP + UDP queued for the same unresolved neighbor: is one dropped?;
  12. a burst of 253 ARPs on Wi-Fi: loss? (gentle-mode default);
  13. WinHTTP against old TLS devices;
  14. Defender scan (`MpCmdRun -Scan -ScanType 3 -File`) of the release
      exe.
  Clean Windows 10/11 VMs and a Public-profile network are not available:
  measurements are from the author's PC only, and the README says so.
* **M1 gate status** (details in `crates/win/README.md`): 1 no limit up
  to 4096; 2 honored as an upper bound, early completions possible; 3
  works without admin (RST 0.2 ms vs ~2 s); 4 no rule, no dialog; 5
  replies within 60 ms (Private only); 8 not observable (gateway always
  Reachable), `Unreachable` rows persist for minutes; 9 SendARP 4.2 s,
  error 67; 10 ~0.37 ms per 59-row snapshot. Open for M2: 6, 7, 8
  (Delay/Probe timing, `ResolveIpNetEntry2`), 10 at 300+ rows, 11, 12, 13;
  14 for M5.
* **M2 real-LAN status** (details in `crates/engine/README.md`, "Real
  network"): alive set at 2.01–2.02 s in every run, 13/13 of
  `Get-NetNeighbor`'s entries found; 6 one device class (`media`)
  answered mDNS reverse PTR; 7 not measurable on a /24; 8 Delay ≈ 5 s
  observed, `ResolveIpNetEntry2` still open; 10 ~2.4 ms per 261-row
  snapshot; 11 n = 1, the echo queued first was lost (inconclusive; the
  pipeline sends UDP only after ARP); 12 wired PC, no loss either way;
  13 0 of 4 HTTPS titles (WinHTTP 12175 ×3, 12152 ×1); firewall rules
  0 → 0. Also found: unicast UDP `sendto` can block ~0.2 s (UDP now has
  its own send thread), excluded cached hosts no longer hold the confirm
  window, gentle pacing catches up after late timer wake-ups. One
  confirming run after the review fixes (link broadcast excluded, MAC
  rules on re-probes, one job per backend): alive set 2.02 s, 13/13,
  excluded host only listed passively (`unconfirmed`), both exclusion
  rails counted 0.
* **M4 status** (details in `crates/win/README.md` "M4" and
  `crates/app/README.md` "Real network (M4)"): 13 still 0 of 4 HTTPS
  titles after the WinHTTP changes, now explained (two servers' key
  exchange refused by Schannel, `SEC_E_INTERNAL_ERROR`; one closes after
  the handshake; one silent); nothing client-side left to fix. A scripted
  GUI scan of the real /24 (`--live`, ports off, the hosts not to probe excluded):
  baseline, rescan merge, Forget → New → Mark as known, a rename kept
  across processes, Wake-on-LAN only recorded; at rest 0–1 frames and
  0 ms CPU in 10 s. `scripts/winrun.sh` forwards every `LANRING_*`
  variable (`LANRING_NET_TESTS` used to be lost, so host tests passed as
  skipped); skipped network tests print `SKIP`.
* **M5 status** (details in `crates/engine/README.md` "M5 measurements",
  the Defender result in `crates/app/README.md`): 14 Defender custom
  scan (`MpCmdRun -Scan -ScanType 3 -File … -DisableRemediation`, local
  only, no sample submission) of the release `lanring.exe` and
  `lanring-cli.exe`: no threats, both exit 0. 8 answered: on this
  Windows 11 an echo to a `Stale` entry shows `Probe` at the next 50 ms
  poll (no `Delay` row seen) and turns `Reachable` 4.7–4.9 s later;
  `ResolveIpNetEntry2` works without admin and makes a live entry
  `Reachable` within 0.05–0.42 s (one call 14–141 ms), but blocks 3.2 s
  and fails with error 67 for a host that left. Worth it for the
  confirm window only on a worker thread of its own (not adopted yet).
  10 at 306 rows: 2.2 ms per snapshot (p95 2.7 ms, max 3.5 ms), about
  7 µs per row, < 2.5 % of a core at 100 ms polling. 6: one `computer`
  answered mDNS reverse PTR this time (M2: one `media`). Not measurable
  here: 7 (needs a /23–/22 sweep), 12 (the PC is wired, not on Wi-Fi),
  13 (device-side, M4), 11 stays at the M2 result (its probe sends to
  every unresolved address, outside the allowed traffic). Two real-LAN
  discovery runs: run 1 (most entries `Unreachable` in the cache
  beforehand) found 7 of 10 hosts that `Get-NetNeighbor` listed as
  `Reachable` right after the scan; the 3 missed ones had `Unreachable`
  entries and resolved only after the scan had ended at 2.01 s (open,
  see the engine README). Run 2 (warm cache): 11/11. Firewall rules with
  `lanring` in the program path: 0 before and 0 after.

## 8. Milestones

| M | work | done when |
|---|---|---|
| M0 | workspace, toolchain, scripts, CI/release, empty crates, this SPEC, empty window with icon/manifest | fmt, clippy (both targets), Linux tests, exe build, import check, net rules, CI green |
| M1 | win: adapters / neighbors / ICMP + `examples/probe_bench.rs`; win: UDP / TCP / DNS / HTTP / WinHTTP / WoL; core: addr / mac / OUI / proto + robustness; core: host / merge / classify / export / known / synth / format | Linux + Windows host tests green; items 1–5 answered in `crates/win/README.md`; deltas recorded here. **Done** (2026-11-29; `proto::wsd` deferred). |
| M2 | engine pipeline + SimBackend; WinBackend + CLI + `lanring-cli` | Sim tests green; on the host `--cli --json --no-ports --exclude <…>` finds the alive set of the /24 in ≤ 3 s and matches `Get-NetNeighbor`. **Done** (2026-11-29; real-LAN runs used `lanring-cli.exe`, the same `run_cli` as `lanring.exe --cli`, which was checked on the own IP only). |
| M3 | GUI shell (main, theme, i18n, settings, harness, panels, table, actions, launchers, known store); ring (geometry, mesh, bands, labels, radar, pulse, tooltip, overview + zoom) | `--demo` screenshots EN/UK light/dark; harness log assertions; app unit tests. **Done** (2026-11-30; screenshots in the git-ignored `shots/m3/`). |
| M4 | live scans in the GUI, rescan merge, new devices, WoL, export, settings, exclude / don't probe, Notes UI, Ukrainian complete, shortcuts, /16 overview frame time | scripted real scan (screenshots stay local); final demo screenshots; Windows host tests leave zero new firewall rules. **Done** (2026-11-30; real-network shots in the git-ignored `shots/m4/real-*`, the final demo set in `shots/m4/final-*`). |
| M5 | review: unsafe audit (every `unsafe` has a SAFETY comment; only in win, console, platform, main), security checklist (§3), firewall-rule audit, Defender scan, items 6–13 measured | findings resolved, CI green. **Done** (2026-12-01; audit fixes in the crate READMEs, `SECURITY.md` new: ICMP quarantined slots, CSV `;` formula prefix, console SAFETY comments, three fuzz-lite tests; `unsafe` only in win and the app's console / platform / main, clean under `clippy::undocumented_unsafe_blocks`; Defender clean; the gate: fmt, clippy both targets, 309 Linux tests, 339 Windows host tests with `LANRING_NET_TESTS=1` (only the `lan` / `lan11` ones `SKIP`), net rules, both release exes through the import check, 0 `lanring` firewall rules before and after, no real addresses or names in the working tree; GitHub CI runs on the next push. Gate fixes: `a1_neighbors` no longer fails when an entry resolves between its two snapshots; `scripts/winrun.sh` retries its `%TEMP%` lookup and says why it fails. Open: test exes that now and then exit 1 with no output under `cargo test` on the host (4 of 19 in one run, 0 in three others; rerun passes); the `DnsCancelQuery` race (`crates/win/README.md`); a copied table row (TSV, `row_text`) has no formula prefix, by design for now). |
| M6 | README (features, demo screenshots, "What LanRing sends", firewall / AV / SmartScreen FAQ, CLI), CHANGELOG 0.1.0, crate READMEs, release notes | history audit (MAC patterns, private IPs outside demo/test ranges, host names, user names, user paths) before the repo goes public; the author decides on public / tag / winget / signing |

## 9. Risks

| risk | mitigation |
|---|---|
| AV PUA / HackTool flags | no packing; VERSIONINFO + asInvoker manifest; modest default ports; public-range confirmation; no raw sockets, no admin; SLSA attestation; WDSI false-positive submission before announcing; SignPath later; README FAQ |
| firewall prompt / rule litter | never listen, never fixed ports, implicit ephemeral binds (verified in M1); CI rail; fixed dev path; firewall-rule count test |
| Wi-Fi client isolation | only self + gateway found → Note `WifiIsolationSuspected` |
| VPN / split tunnel | tunnel/PPP adapters deprioritized and scanned routed; PTR only to the chosen adapter's private DNS |
| 256-entry neighbor cache | sequential /24 batches with pacing; Note `NeighborCacheFull` on ICMP resource errors |
| stale entries of ICMP-dropping PCs | `Unconfirmed` until the 7 s confirm window; TCP 445/135 RST/SYN-ACK and NBSTAT replies count as alive |
| closed-port RST takes ~2 s without the RTO ioctl | own 400 ms deadline (Filtered); ARP covers liveness on-link |
| repeaters / proxy ARP | `shared_mac`, `MacIp` keys |
| IDS / sensitive hosts on the LAN | exclude list, Don't probe, port-probe toggle, `--no-ports` |
| hostile responses / floods | bounded parsers and buffers, per-host reply caps, bounded channel, sanitize |
| panics kill the app | fuzz-lite, lint denies, crash-note hook |
| Hyper-V / WSL vEthernet | hidden unless it has a gateway |
| IPv6 | out of MVP scope (IPv4 only); later: IPv6 neighbors sharing a MAC in the tooltip |
