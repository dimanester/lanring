# lanring-engine

The scan pipeline of LanRing (SPEC.md §1.3, §2): target selection, the
sweep, names, ports and titles, events for the GUI and the CLI, and
`known.json` on disk. It talks to the network only through the `Backend`
trait, with two implementations: the simulator (`sim`) and the Windows
backend (`winnet`) over `lanring-win`. The CLI (`cli`, binary
`lanring-cli`) runs on either. The crate is
`#![forbid(unsafe_code)]` and the whole platform-independent part is
tested on Linux.

| module | content |
|---|---|
| `backend` | `Backend` (`now_us`, `adapters`, `computer_name`, `submit`, `next`, `wake`), `Cmd`, `Reply`, `HttpReply`; re-exports the M1 worker types of `lanring-win` (`EchoReply`/`EchoStatus`, `TcpResult`/`TcpState` with `Error`, `PtrResult`, `UdpReply`/`UdpKind`, `Neighbor`/`NeighborState`, `Adapter`) |
| `scan` | `ScanRequest`, `Target`, `ScanOptions`, `ExcludeList`, `ScanJob` (`start`, `cancel`, `try_iter`, `try_iter_timed`, `recv_timeout`, `wait`, `join`), `ScanEvent`, `TimedEvent`, `Progress`, `Phase`, `Note`, `SourceStats`, `ScanSummary`, `NetworkInfo`, `LinkScope`, `StartError`, `plan()` |
| `pipeline` | `plan` (target, batches, safety rules), `ScanPlan`, `PlannedBatch`, the orchestrator state machine, `pacing_count`, `netbios_name`, `eta_ms` and the timing constants |
| `sim` | `SimBackend` (virtual time, command log), `SimNetwork`, `SimHost`, `SimOptions`, `Pacing`, `unicast_recipients` |
| `store` | `KnownFile` (`load`, `save`, `record`), `LoadReport`, `SaveReport`, `StoreError`, `data_dir`, `record_summary` |
| `winnet` | `WinBackend` (`new`, `stats`, `set_exclude`, `http_threads`), `WinStats`, `INBOUND_CAPACITY`, `ICMP_IN_FLIGHT`, `TCP_SOCKETS`, `HTTP_WORKERS` |
| `cli` | `run_cli`, `run_cli_with` + `CliIo` (any backend, explicit streams), `parse_args` → `Command` / `ScanArgs` / `Format`, `summary_line`, exit-code constants |

## Design notes

* **One thread per scan, one loop.** `ScanJob::start` plans the scan
  synchronously, so refusals come back as `StartError` before anything
  is sent. It then spawns the orchestrator. The orchestrator is a single
  loop: run due timers and request expiries, start queued work within
  the concurrency limits, flush coalesced host updates, emit progress,
  then `Backend::next(earliest wake-up)`. Everything it decides depends
  only on replies and the backend clock. Two runs over the same
  simulator give the same events at the same virtual times, and a test
  asserts this.
* **Time comes from the backend.** The simulator jumps its clock
  (`Pacing::Instant`): a 7 s scan of the demo /24 takes 3–5 ms of wall
  time. `Pacing::RealTime { speed }` follows the wall clock, scaled, for
  the GUI's `--demo`. At speed 2 the demo scan animates for about 3.5 s.
* **Tokens.** Every ICMP, TCP, PTR and HTTP command carries a token
  `job serial << 32 | sequence`. A reply whose token is not outstanding
  (from an earlier job on the same backend, or one abandoned at a
  deadline) is ignored. Each outstanding request also has its own expiry
  (timeout plus a grace), so a reply lost in a full bounded channel
  never stalls the scan.
* **Follow-ups wait for the MAC.** On-link, a host gets NBSTAT, mDNS,
  SSDP, PTR, TCP and HTTP only once its MAC is known from the neighbor
  table, or after the sweep. Excludes and "Don't probe" given as MACs
  (CLI, settings, the known store) therefore apply before anything but
  the first echo goes out. An echo reply means ARP has resolved, so the
  next 100 ms poll shows the MAC. Only IP excludes keep even the first
  echo from going out. MAC excludes found in the neighbor snapshot taken
  before the first batch keep it from going out too. A re-probe
  (`discovery: false`) probes at once, except when a MAC-keyed rule
  exists: then it too waits for the MAC. A known-store "Don't probe"
  device keyed by MAC also covers its last IP while that address's MAC
  is not known.
* **The link's own network and broadcast addresses** (of the adapter's
  prefix) are treated as excluded, even when the typed range lists them
  (`a.b.c.0-255`, a single `a.b.c.255`, a /22 around the on-link /24):
  an echo to the broadcast address would reach every host on the link,
  excluded ones included.
* **One job per backend at a time.** A job's orchestrator waits until
  the previous job on the same backend has ended (its `CancelAll` sent)
  before it submits anything; a job cancelled while it waits ends with
  an empty cancelled `Done` without touching the backend. Two jobs
  running at once used to steal each other's replies from the one
  inbound stream, and a cancelled job's final `CancelAll` cancelled the
  new job's work ("Stop, then Scan" in the GUI).
* **Safety rails.** Every command passes `Orch::send`, a last-line guard.
  It refuses unicast to an excluded host, anything but ICMP to a "Don't
  probe" host, and PTR queries about either of them or sent to such a
  DNS server (`SourceStats::guard_blocked`, 0 in every test because the
  queues filter first). Multicast SSDP / mDNS cannot be targeted and is
  allowed. Excluded hosts still appear passively, from the neighbor
  table or multicast replies. UDP from outside the scanned range is
  ignored, and at most 8 datagrams per host and protocol are parsed. A
  SSDP `LOCATION` goes through `validate_location` and is fetched once
  per (ip, location), at most 64 per scan.
* **Batches overlap.** A /24 batch's sweep lasts 2 s. Its names, ports
  and titles run on global queues while the next batch sweeps. The hard
  10 s deadline is per batch: its queued and outstanding work is dropped
  and late replies are ignored. `CancelAll` goes out once, at the end
  (it would also cancel the other batches' work). A sweep longer than
  the default 2 s moves the confirm window and the deadline with it
  (`confirm_ms`: max(7 s, sweep + 5 s); `deadline_ms`: max(10 s, sweep
  + 8 s)); with `--sweep 10000` the deadline used to fire with the
  sweep, so the alive set was never published.
* **Coalescing.** A host is announced once (`HostFound`); later changes
  come as `HostUpdated` at most once per 50 ms per host. Progress comes
  at most once per 100 ms. On normal completion the scan waits for
  pending host updates (≤ 50 ms) before `Done`. After a cancel, `Done`
  comes at once, and its host list is the authoritative one.
* **Finalizing** follows the core README's obligations:
  `mark_shared_macs` over all hosts, then `classify(host,
  short_vendor(vendor(mac)))`. `record_scan` gets the same hosts
  (`store::record_summary` / `KnownFile::record`). `KnownFile::save`
  calls `clear_pending` after the write. Live events use the same
  classification with a running MAC count, so `Done` agrees with the
  last events.

## How the timeline maps to code

On-link batch, t = batch start (SPEC.md §2.4). The names are methods and
timers of `pipeline::Orch`.

| t | SPEC | code |
|---|---|---|
| before 0 | — | `Cmd::Begin { if_index, source, multicast_if }`; one neighbor snapshot (`first_snapshot`): network identity (gateway MAC), known-store "Don't probe" devices, MAC excludes → IPs. Batch 0 waits for it (≤ 500 ms). |
| 0 | snapshot, self, gateway | `start_batch`: `ensure_self` (adapter MAC, `netbios_name(computer_name())` in the NBNS slot, never pinged, no UDP names); the gateway record; the last snapshot's rows (`apply_row`: Reachable = ARP evidence; Stale / Delay / Probe / Permanent = candidate). |
| 0–50 ms | ICMP to all but self / excluded; multicast | kick 1 to every address (alive ones too, for RTT/TTL), ≤ 1024 echoes in flight, gentle 4 ms apart; `multicast_round` (SSDP M-SEARCH, mDNS `_services` QU), first on-link batch only. |
| 0.5 s | multicast again | `Timer::Multicast`. |
| every 100 ms | poll neighbors | `poll_due` / `request_snapshot`; `process_rows` → `apply_row`. |
| on found | NBSTAT, mDNS PTR (+600 ms), PTR, unicast SSDP, TCP | `evidence` → `maybe_followups` → `start_followups`: `open_probe` (NBSTAT, retried by `Timer::UdpRetry`; mDNS reverse PTR likewise; unicast SSDP waits 1 s), PTR queue (≤ 32, 1.5 s, private adapter DNS only, no interface index), all ports (≤ 256 sockets). `handle_tcp` → `maybe_title` for open 80/8080/5000 and 443/8443 (≤ 8); `handle_udp` → `validate_location` → `queue_locations` (≤ 4). |
| 1.2 s | second kick | `Timer::Kick2`: every address not alive yet. Non-`Ok` echoes are no evidence (`stats.echo_no_answer`); `Other(11006)` raises `NeighborCacheFull`. |
| 2.0 s | alive set; Unconfirmed | `Timer::SweepEnd` takes one more snapshot, then `finish_sweep`: candidates without evidence → `make_unconfirmed` (published), and they get the follow-ups too, so a TCP RST or an NBSTAT answer confirms an ICMP-dropping PC. Pacing for the next batch starts here. |
| 2–7 s | confirm window | polls every 250 ms while unconfirmed hosts remain; Reachable confirms (`evidence`); Unreachable drops (`lose`: `HostUpdated` with `NoResponse`, left out of the summary). `Timer::ConfirmEnd` closes the window. |
| ≤ 10 s | hard deadline | `Timer::Deadline` → `abandon`. |

Routed batches: no neighbor polling, no multicast, no mDNS / SSDP /
HTTP. Kicks at 0 and 1.2 s, TCP discovery on 80, 443, 22, 445 and 3389
(when ports are on and the range is ≤ 4096 addresses, 800 ms), then
NBSTAT, PTR and the remaining ports. Up to four routed batches sweep at
once. The identity of a routed scan is the range itself (`net=…`), so it
never merges into the local network's known entry.

Pacing (SPEC.md §2.5 with the M1 correction): when an on-link batch has
swept and another follows, the next starts once
`pacing_count(rows, baseline) < 64` or 3 s have passed. The count is
`Incomplete` rows plus `Unreachable` rows that were not `Unreachable`
in `baseline`, the snapshot at the start of the batch that just swept.
Unreachable rows older than that never count.

## Simulator

`SimBackend` answers every `Cmd` from a `SimNetwork`: one adapter plus
`SimHost`s, each a `core::synth::HostProfile` with its cached
neighbor-cache entry and an optional SSDP flood. `SimNetwork::demo(seed,
wide)` uses `core::synth::demo_network`. The gateway is cached Reachable,
the demo's gone device Stale, and about a quarter of the other devices
(chosen by the seed) Stale, so ICMP-dropping ones exercise the confirm
window. The neighbor model (Incomplete → Reachable / Unreachable 1.5 s,
Stale → Delay 5 s → Probe → Reachable, or Unreachable after 3 s, the
early `DestUnreachable` after 3 ms on an Unreachable entry, the cache
capacity) is in the module docs. Its timings are assumptions where M1
could not measure them. The command log (`cmd_log`,
`unicast_recipients`) is what the safety tests assert on.

## Tests

`cargo test -p lanring-engine`: 17 unit tests and 54 integration tests in
`tests/` (`timeline`, `safety`, `large`, `events`, `store_io`,
`win_cli`, `review`); `win_backend`, the host half of `win_cli` and `win_lan` run
on the Windows host only:

* timeline: alive set at 2.0 s, the two kicks, early ICMP completion,
  Delay/Probe confirmation, a gone device dropped or left unconfirmed,
  multicast at 0 / 0.5 s and polling every 100 ms, follow-ups (NBSTAT
  retry, PTR to the private DNS only, nothing but TCP and PTR to this
  PC), public DNS, hard deadline, neighbor table failure, determinism, no
  busy loop on a one-address scan, an excluded cached host does not hold
  the confirm window open;
* safety: IP / range / MAC / DNS-server excludes (from the command log:
  no unicast command of any kind reaches them), "Don't probe" by option
  and by known store (ICMP only), floods and out-of-range replies,
  refusals and caps, automatic target rules;
* large: sparse /22 pacing (the 3 s cap), dense /22 (no wait, also with
  150 old Unreachable rows), cache-full note, routed mode, four routed
  batches at once; excludes over every other code path (routed batches,
  the paced /22, a re-probe of the excluded address, gentle mode, a
  cancelled scan);
* events: coalescing limits, end-to-end results equal to
  `core::synth`'s expected hosts (names and name priority, MACs,
  services, ports, titles, UPnP, kind, shared MAC; 3 seeds), cancel
  mid-scan (`Done` within 250 ms of wall time), drop cancels, real-time
  demo pacing, known store (baseline, new device, `OfflineKnown` on
  rescan), Wi-Fi isolation and no-multicast notes, re-probe, gentle
  mode;
* store: data dir override, atomic write (no temp file left), corrupt
  file moved to `known.json.bad-<ts>`, newer file left alone, two
  writers merging, eight writers saving at the same moment (every edit
  kept, no lock or temporary file left);
* review (regressions of the M2 review): a 10 s sweep still publishes
  the alive set and runs the follow-ups; a re-probe honors a MAC exclude
  and a known-store "Don't probe" device the neighbor table forgot
  (ICMP only); two jobs on one backend are serialized (also cancel then
  start at once); the link's network and broadcast addresses get nothing
  for `a.b.c.0-255`, `a.b.c.255` and a /22 around the on-link /24;
* win_cli (simulator): JSON / table / CSV output, `--all`, excludes
  (from the command log), exit codes 0 / 1 / 2 / 3 / 130 (1 also for a
  `--remember` that cannot save), Ctrl+C
  (the interrupt flag) prints partial results with `"cancelled": true`,
  `--adapter`, `--list-adapters`, `--remember` then `--known` in a
  scratch data directory;
* unit: argument parsing and usage errors, `WinBackend` `wake` / `next`
  timeout, the HTTP pool against a closed loopback port and its cancel,
  the backend's own exclude list.

All of them also pass on the Windows host
(`LANRING_WIN_FIXED=1 cargo test --target x86_64-pc-windows-gnu -p
lanring-engine`). With `LANRING_NET_TESTS=1` (`scripts/winrun.sh`
forwards every `LANRING_*` variable to Windows; a skipped test prints a
`SKIP` line) six more run there, on loopback and the own IP only, with no names
(so no multicast and no DNS):

* win_backend: Begin, ICMP to 127.0.0.1 and the own IP, a closed
  loopback port answers `Closed` within 300 ms, a neighbor snapshot,
  drop within 3 s; HTTP through the pool against a loopback test
  listener and a cancel that suppresses the reply; a `ScanJob` over the
  own IP as a one-address range, then a cancelled one (`Done` < 0.5 s);
* win_cli host: `--list-adapters --json`, a usage error, a scan of the
  own IP (`self`, exit 0), an interrupted one (exit 130).

`win_lan` (item 11 below) runs only with `LANRING_NET_TESTS=lan11` and a
mandatory `LANRING_EXCLUDE` list: the local dev exclude list of hosts
that must receive nothing (IP entries in the `--exclude` syntax; kept in
the environment, never committed). The test refuses to run without it
and sends nothing to a listed address.

## Measurements (simulator)

Virtual times on the demo network. These follow from the timeline
constants and the simulator's model, not from a real LAN; the real-LAN
numbers are in "Real network" below. `cargo run --release
-p lanring-engine --example sim_bench` prints them.

| scan | virtual time | wall time (release) | alive | notes |
|---|---|---|---|---|
| demo /24, 3 seeds | alive set 2.0 s, done 7.0 s | 3–5 ms | 37 of 38 (1 unconfirmed) | 28 named, all by 3 s; ~1510 commands (≈470 echoes, 760 TCP, 175 UDP, 38 PTR, 23 HTTP, 40 snapshots) |
| demo /24, no ports | done 7.0 s | 2.6 ms | 37 | 731 commands |
| wide demo /22 | 20.3 s | 32 ms | 118 | batches start at 0, 5, 10 and 15 s (sparse: the 3 s pacing cap) |
| dense /22 (sim) | batches every 2.0 s | — | > 900 | pacing never waits |

The 7.0 s of the /24 is the confirm window: the demo has one cached
device that is gone, and it stays `Unconfirmed` until 7 s, as SPEC.md
§2.4 expects. Without such an entry the scan ends when the last name,
port and title are in.

The corrected pacing rule makes every sparse batch wait the full 3 s:
the dead addresses of the batch that just swept are new `Unreachable`
rows, far more than 64. A sparse /20 would then take about 16 × 5 s =
80 s, not the SPEC's "~35 s". The rule is a pure function
(`pacing_count`) and easy to change once the real-LAN runs measure the
cache (SPEC.md §7 item 7).

## CLI

`lanring-cli [TARGET] [options]` (console subsystem) and `lanring.exe
--cli [TARGET] [options]` (the GUI binary attaches a console first) run
the same `cli::run_cli`. Parsing follows RingScan: `--opt value` and
`--opt=value`; a bare `--cli` is ignored. `lanring-cli --help` lists
everything; the options are those of SPEC.md §6:

| group | options |
|---|---|
| target | omitted = auto; CIDR, range (`a.b.c.d-e`, `a.b.c.d-w.x.y.z`) or one IP; `--adapter <name\|index>` (connection name or interface index) |
| output | table (default), `--json` (`export::to_json`, schema 1), `--csv` (`export::to_csv`); `--all` adds no-response addresses (and offline known devices) |
| probing | `--ports <list\|default\|none>`, `--no-ports`, `--timeout <ms>` (TCP, 50–10000; ICMP = max(ms, 1000)), `--sweep <ms>` (500–10000), `--no-names` (no NBSTAT / mDNS / SSDP / PTR), `--no-dns`, `--allow-public-dns`, `--no-http`, `--exclude <ip\|cidr\|range\|mac,…>` (repeatable), `--gentle` |
| safety | `--allow-public`, `--max-hosts <N>` (default 4096, at most 65536) |
| known store | `--known` (custom names, first / last seen, `new`; read-only), `--remember` (also records a completed scan; implies `--known`) |
| other | `--wake <MAC> [--broadcast <ip>]` (default: the directed broadcast of the best adapter's network), `--list-adapters [--json]`, `--progress` / `--no-progress` (stderr; default when stderr is a terminal), `--trace`, `--version`, `-h` |

* **Exit codes:** 0 completed; 1 could not run (no adapter, `--adapter`
  not found, ICMP unavailable, known.json unreadable, `--remember`
  could not save known.json (M4; the results are printed all the same),
  WoL send failed);
  2 usage; 3 refused by a safety rule (`StartError::exit_code`); 130
  interrupted.
* **Ctrl+C** (`lanring_win::console::on_ctrl_c`, a safe wrapper over
  `SetConsoleCtrlHandler`): the first one cancels the scan and the
  partial results are printed with `"cancelled": true` (exit 130); a
  second one ends the process.
* **`--trace`** (not in the SPEC; for measurements) writes every event
  with its scan time to stderr, then one line of `WinBackend` counters:
  neighbor snapshot cost and rows, dropped replies, UDP send times, HTTP
  outcomes with WinHTTP codes, commands blocked by the backend's exclude
  list, the longest `submit` per command and how late `next` woke.
* **Second exclusion rail:** `run_cli` also hands `--exclude` to
  `WinBackend::set_exclude`, which drops any command addressed to, or
  asking a DNS server about, an excluded address (IP and range entries;
  MACs stay with the pipeline). It counted 0 in every real run.
* `--known` / `--remember` use `%APPDATA%\LanRing\data\known.json`
  (`LANRING_DATA_DIR` overrides it). `new` is only set for alive hosts.
  A save (re-read, merge, write, rename) holds `known.json.lock`
  (`create_new`; a lock older than 30 s is stale and removed; after 3 s
  the save goes ahead unlocked), so the GUI and a `--remember` run that
  save at the same moment take turns; a rename that Windows refuses with
  "access denied" (a scanner holding the file) is retried 10 × 50 ms.

## Real network

The Windows backend and the first real-LAN runs (M2). Everything comes
from one machine, the author's PC: Windows 11, standard user, wired
Gigabit Ethernet, Private profile, a home /24 with 13–14 live hosts and
261 neighbor rows on the interface. Every run passed the hosts the
author asked not to probe with `--exclude <hosts>`. Raw output stays in the
git-ignored `measure/` (`m2-*`); only aggregates are here.

### WinBackend

`winnet::WinBackend` maps every `Cmd` to a `lanring-win` worker (module
docs): `Pinger` (1024 in flight) for the source address of `Begin`,
`UdpEndpoint` (NBNS, mDNS, SSDP) for its multicast interface, one
`TcpProber` (256 sockets), one `PtrResolver` (no interface index), and
a lazily grown pool of up to 12 HTTP threads (`http_get`, WinHTTP
`https_get` for TLS). All workers deliver into one
`sync_channel(4096)`; `next` is a `recv_timeout` on it, `wake` puts a
marker in. `CancelAll` maps to `cancel_queued` / `cancel_all` and an
HTTP epoch (results of requests in flight are dropped) and a UDP epoch
(datagrams still queued for the send thread are dropped; the same on
drop, which used to wait for the whole queue). A worker that cannot
start answers its commands with an error at once and raises its note
(`IcmpUnavailable`, `RtoIoctlUnavailable`) on every `Begin`, so a second
scan on the same backend (the GUI) reports it too; the next `Begin`
retries a missing pinger or UDP endpoint. The HTTP pool starts another
thread whenever more jobs are queued than threads are idle (a woken
idle thread used to count as free, so two quick jobs ran one after the
other). Drop stops and joins the HTTP and UDP-send threads, drops the
socket workers (they join) and closes every `Pinger`. Off Windows the
type builds and its workers report `Unsupported`, so the CLI tests and
the loopback HTTP tests also run on Linux.

**`sendto` blocks.** A unicast UDP `sendto` on the non-blocking,
unbound sockets took up to 130–410 ms per call on this PC (multicast:
≤ 0.8 ms). Done on the orchestrator thread, this stalled neighbor
polling and once pushed the alive set to 2.20 s. UDP now goes through a
send thread of its own; the longest `submit` of any command is ≤ 4 ms
(`begin` ~3 ms, a 261-row snapshot ~3 ms, everything else < 0.3 ms).
`next` wakes up to 14–22 ms late (Windows' 15.6 ms timer tick), so
the 100 ms polls land every 100–120 ms.

### Discovery without ports (item: M2 gate)

5 runs of `--json --no-ports --exclude <hosts> --progress --trace`,
30 s apart, each followed by `Get-NetNeighbor -AddressFamily IPv4`:

| | result |
|---|---|
| alive set published | 2.01–2.02 s in all 5 runs (SPEC target ≤ 3 s) |
| hosts found | 14 alive (self included) + the excluded host listed passively as `unconfirmed` (it is in the cache; it got nothing) |
| when found | every alive host by 0.33 s at the latest (the neighbor cache was warm); 0 hosts found after the alive set |
| total time | 2.13–2.17 s (2 runs), 5.08–5.37 s (3 runs): an ICMP-dropping phone with a cached `Stale` entry is published `Unconfirmed` at 2.0 s and confirmed by its Delay → Probe → Reachable transition 5.0–5.4 s after its first echo |
| vs `Get-NetNeighbor` | Reachable/Stale entries with a MAC in the /24 (excluded host removed): 13 in every run; found by us and listed: 13/13 each time; listed but not found: 0; found but not listed: 0 (self is not in the table) |
| evidence | ARP 13, ICMP 12–13, UDP 3 of 14 |
| names | 3 of 14 alive hosts named (21 %): NBSTAT 1 (7 %), mDNS 1 (7 %), PTR 1 (7 %), SSDP friendlyName 1 (7 %), the same in every run |
| traffic | 491–492 echoes (two kicks), 67 UDP datagrams, 14 PTR queries, 2 HTTP (SSDP descriptions), 20–33 snapshots |
| safety | `guard_blocked` 0 and the backend's own exclude list blocked 0 in every run |

All 5 runs were taken after the item 11 probe had resolved the cache,
so "cold cache" alive-set timing is not covered. Without admin rights
the neighbor cache cannot be flushed; on a cold cache hosts are found
by their echo reply or by the 100 ms polls after ARP resolves, still
before 2.0 s.

**Confirming run after the review fixes** (M2 gate; the review changed
the exclusion code: the link's network and broadcast addresses, MAC
rules on re-probes, one job per backend). One run of the same command
with the release `lanring-cli.exe`: alive set at 2.02 s, done in
2.19 s; 14 alive, every one found by 0.14 s; the excluded host again
only listed passively (`unconfirmed`, from the cache). `Get-NetNeighbor`
afterwards: 13/13 listed entries found, 0 missed, 1 extra (self).
Evidence ARP 2, ICMP 13, UDP 3 (the cache had partly aged since the
earlier runs, so most hosts were found by their echo reply this time);
the same 3 hosts named; 491 echoes, 68 UDP datagrams, 14 PTR, 2 HTTP, 20
snapshots (2.44 ms average, 261 rows); `guard_blocked` 0, blocked by the
backend's exclude list 0, dropped replies 0. Firewall rules with
`lanring` in the program path: still 0.

### With ports

One run with the default 20 ports (`--json --exclude <hosts>`): done in
2.07 s (alive set 2.01 s), 14 alive, 280 TCP probes, 8 hosts with 22
open ports in total. 14 HTTP(S) requests: 10 plain HTTP (8 ok, 2
timed out) gave 5 page titles and 1 parsed UPnP device description
(of 2 SSDP description fetches). An earlier run of the same command
took 5.14 s (the ICMP-dropping phone again).

### SPEC §7 items

| item | result |
|---|---|
| 6. mDNS reverse PTR | 1 of 14 alive hosts answered, kind `media` (the same host in all 6 runs). No `computer`, `phone`, `tv`, `iot`, `console`, `router` or `camera` host answered. |
| 7. neighbor cache at 256 on /23–/22 | Not measurable on a /24 home LAN (not allowed). |
| 8. Stale → Delay → Probe | Partly observed: hosts with a cached `Stale` entry that answer ICMP stay out of `Reachable` until about 5.0 s after the first echo (Delay 5 s, then a unicast probe), and the ICMP-dropping phone was confirmed at 5.0–5.4 s. The 7 s confirm window fits. |
| 10. `GetIpNetTable2` with 261 rows | 2.32–2.45 ms per snapshot on average, max 3.45 ms (about 9 µs per row, vs 6 µs at 59 rows in M1); at 100 ms polling < 3.5 % of one core. |
| 11. ICMP + UDP to one unresolved neighbor | Probe before any scan (`tests/win_lan.rs`): 250 addresses without a resolved entry got an echo and an NBSTAT request back to back (half echo first, half NBSTAT first); 7 answered ICMP at once and 8 once resolved, 1 answered NBSTAT once resolved. That one host (echo first) lost the echo and answered the NBSTAT, which suggests Windows keeps only the last packet queued for an unresolved neighbor; n = 1, so not conclusive. The pipeline is not affected: unicast UDP goes out only once the host's MAC is known (follow-ups wait for ARP). |
| 12. ARP burst loss | Not measurable as specified: this PC is wired, not on Wi-Fi. Burst vs `--gentle` (2 runs each, after the pacing fix): 14 alive in all 4. |
| 13. WinHTTP against LAN devices | 4 HTTPS requests (443 ×2, 8443 ×2) to 2 devices, 0 titles: 3 × `ERROR_WINHTTP_SECURE_FAILURE` (12175), 1 × `ERROR_WINHTTP_INVALID_SERVER_RESPONSE` (12152). An earlier run: 1 timed out, 3 failed. Most likely old TLS versions or ciphers that Schannel refuses (`SECURE_PROTOCOLS` is not overridden, see `lanring-win`'s open issues). |
| firewall rules | `Get-NetFirewallApplicationFilter` entries with `lanring` in the program path: 0 before and 0 after all M2 runs (host tests, item 11, every CLI scan, `lanring.exe --cli`). |

### Fixed after the first real runs

* **Excluded hosts held the confirm window open.** The excluded host is
  in the cache as `Stale`; it is listed passively as `Unconfirmed` but
  never gets a packet, so its entry never moves, and every scan waited
  the whole 7 s. It no longer counts for the window (test
  `an_excluded_cached_host_does_not_hold_the_confirm_window`). Totals
  went from 7.0 s in all 5 runs to 2.1–5.4 s.
* **Gentle mode sent one echo per ~7.7 ms instead of 4 ms** (each wait
  overshoots by up to one timer tick), so kick 1 took the whole sweep
  and kick 2 hardly ran (283–294 echoes instead of ~490). Pacing now
  follows a schedule and catches up after a late wake-up in bursts of at
  most 4; gentle runs now send 384–492 echoes.
* **`sendto` on the orchestrator thread** (above).
* **Repeated identical `HostUpdated`.** Every neighbor poll re-confirmed
  Reachable hosts and emitted an unchanged snapshot (~30 updates per
  scan for the gateway). An update equal to the last one emitted is now
  skipped.

### M5 measurements

The same PC and LAN on another day, fewer devices online (8–12 alive
hosts, 306 neighbor rows in total, 260 on the interface). Raw output in
`measure/m5-*`. Traffic: two runs of the release `lanring-cli.exe
--json --no-ports --exclude <hosts> --progress --trace`, and two
`probe_bench resolve` runs (one echo and at most one
`ResolveIpNetEntry2` to each host already cached as `Stale` on the own
/24; the excluded hosts and this PC never targeted). No port probes.

| item | result |
|---|---|
| discovery, run 1 (most entries `Unreachable` beforehand) | alive set and done at 2.01 s; 8 alive (self included); every host found by 0.33 s; `Get-NetNeighbor` right after the scan listed 10 entries as `Reachable`: 7 found, **3 missed**, 0 extra. All 3 had `Unreachable` entries before the scan and resolved only after it ended (see Open issues). |
| discovery, run 2 (warm cache) | alive set 2.02 s, done 2.73 s; 12 alive + the excluded host listed passively as `unconfirmed`; 11/11 listed entries found, 0 missed, 0 extra; one host whose entry was not cached was found by ARP at 1.52 s (it answered kick 2). |
| names | 3 hosts named in both runs: NBSTAT 1, mDNS 1, PTR 1, SSDP 1 |
| traffic | 494–497 echoes, 37–57 UDP datagrams, 8–12 PTR, 1 HTTP, 20 snapshots; `guard_blocked` 0 and the backend's exclude list blocked 0 in both runs |
| 6. mDNS reverse PTR | 1 host per run, kind `computer` (M2: 1, `media`, not seen this time) |
| 8. `Stale` → `Reachable` | One echo to a `Stale` entry: `Probe` at the next 50 ms poll (no `Delay` row was ever seen), `Reachable` 4.66–4.88 s later (6 of 7 hosts; the 7th had left and went `Unreachable` at 7.8 s). With `ResolveIpNetEntry2` right after the echo (no admin needed): 6 of 7 `Reachable` within 0.05–0.42 s, each call 14–141 ms; the 7th (a host that had left) blocked the call 3.17 s and failed with error 67 (`ERROR_BAD_NET_NAME`). |
| 10. `GetIpNetTable2` at 306 rows | 2 × 500 snapshots: average 2.20–2.24 ms, p50 2.12–2.16 ms, p95 2.60–2.68 ms, max 2.9–3.5 ms (about 7 µs per row); during the scans 2.23–2.27 ms average (260 rows). At 100 ms polling < 2.5 % of one core. |
| 7, 11, 12, 13 | 7 needs a /23–/22 sweep; 12 needs Wi-Fi (the PC is wired); 13 is device-side (M4); 11 stays at the M2 result (its probe sends to every unresolved address, beyond the traffic allowed here). |
| firewall rules | `lanring` in the program path: 0 before, 0 after every run. |

**Is `ResolveIpNetEntry2` worth it?** For the confirm window, yes: an
ICMP-dropping host with a cached entry would be confirmed in tens of
milliseconds instead of ~5 s, so most such scans would end near 2.1 s
instead of 5.0–5.4 s. But the call blocks (3.2 s for a host that has
left), so it needs its own worker thread (or a few), one call per
`Unconfirmed` host, never for excluded or Don't-probe hosts, and its ARP
counts as traffic to that host. Not adopted yet; `lanring_win::neighbors
::resolve_entry` exists for the measurement only.

## Open issues

* **Hosts that resolve after 2.0 s are missed** (M5, run 1). Three
  live hosts whose neighbor entries were `Unreachable` before the scan
  answered neither kick in time: their entries became `Reachable` only
  after the scan had finished at 2.01 s (no `Unconfirmed` host held the
  confirm window), so the scan did not list them. A host in the same
  state in run 2 answered kick 2 and was found at 1.52 s. The likely
  cause is Windows' ARP retry schedule (about 1 s apart) for entries
  that start out `Unreachable`, combined with devices that answer ARP
  late. A possible fix: keep polling the table after the alive set
  while addresses of the batch are `Incomplete` (bounded, e.g. to 3.5 s)
  and publish them late. Not reproducible on demand (the cache cannot be
  flushed without admin), n = 1.
* MAC excludes cannot stop the very first echo to a host the neighbor
  table did not list before the scan (the MAC is not known yet). IP
  excludes can. The real-LAN runs must exclude by IP.
* Windows' neighbor cache limit is still unmeasured (item 7 needs a
  /22). The ~5 s from a used `Stale` entry to `Reachable` matches the
  simulator's Delay + Probe; Windows reports the whole wait as `Probe`
  (M5), and the 1024 entries are still an assumption.
* All 5 M2 discovery runs had a warm neighbor cache; the one M5 run with
  a cold one missed 3 hosts (first item).
* UDP datagrams go out one at a time from one send thread, so one
  `sendto` that blocks ~0.2 s delays the datagrams queued behind it.
* HTTPS titles failed on every LAN device tried (item 13). M4 added
  TLS 1.0/1.1, retries and diagnostics to `https_get`; the devices still
  fail for server-side reasons (`crates/win/README.md`, "M4").
* The Ctrl+C handler itself is only exercised by hand; the tests set the
  interrupt flag directly.
* The pacing rule's 3 s cap dominates sparse large scans (see above).
* ~~A `--remember` whose save fails prints the error and still exits 0.~~
  It exits 1 since M4 (test `remember_that_cannot_save_exits_1`).
* After the review fixes only the discovery run (no ports) was
  repeated on the real LAN. The HTTP pool now runs two quickly queued
  requests in parallel, so the "With ports" numbers may shift slightly.
* A MAC exclude still cannot stop the first echo of a re-probe to a host
  the neighbor table did not list.
* Multicast discovery runs once per scan, on the first on-link batch.
  Replies are accepted until the scan ends; there is no separate 3 s
  window.
