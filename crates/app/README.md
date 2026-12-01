# lanring (GUI)

The LanRing window: the scanned network as a ring (every address of the
range is one slot, clockwise from 12 o'clock) next to a host table, with a
toolbar, a left panel and a status bar. Built on eframe/egui 0.37 (wgpu on
Direct3D 12, 4× MSAA) with RingScan's Windows 11 look (Segoe UI Variable,
Segoe Fluent Icons, light/dark following the system), Ukrainian and
English. Scans come from `lanring-engine`, OS integration from
`lanring-win`. The design is SPEC.md §4.

## Command line

```text
lanring.exe                     the window ("Scan on start": never on the first start)
lanring.exe --cli [TARGET] ...  headless scan (lanring-engine's CLI; --cli --help)
lanring.exe --demo[=wide]       the synthetic demo network through the simulator
                                (192.168.77.0/24, or a /22 with =wide); no traffic
lanring.exe --script "CMDS"     UI test harness (see below); --script-file FILE
lanring.exe --live --script ... a scripted run on the real network (development;
                                its scans need `set exclude ...` first)
```

`--cli` runs before any window exists; `console.rs` attaches to the parent
console (or creates one) unless the output is redirected. A panic leaves a
short note in `%TEMP%\lanring-crash.txt` (version, thread, place, message;
local only) before the release build aborts.

## Using it

| Input | Action |
|---|---|
| Scan (or Enter in the range field, F5) | scan the range in the field, or the adapter's network when it is empty |
| Stop, Esc | stop the scan (Esc clears the selection when nothing runs) |
| click on a slot / a row | select (the other side follows: the table scrolls to the row) |
| double click, Enter | the default action: the host's web page when it has one |
| right click on a slot / a row | the host menu (below) |
| ↑ / ↓ | move the selection in the table's order |
| F2 | edit the custom name inline (Enter saves, Esc cancels) |
| Ctrl+C | copy the IP of the hovered or selected host |
| Ctrl+F | the search box |

The host menu (one menu for the ring and the table, RingScan's `item()`
helper): Open in browser (a submenu per open web port) · Remote Desktop ·
SSH · Open shares · Ping in a console · Wake up (Wake-on-LAN, MAC known) ·
Rename… · Copy (IP, MAC, name, row) · Probe again · Don't probe · Mark as
known · Forget…. Entries that do not apply are disabled (no port 3389: no
Remote Desktop; not in the known store yet: no rename).

While a dialog is open (a confirmation, Support, About) none of the
shortcuts act on what is behind it.

Toolbar: range field (validated as typed; empty = automatic, its hint shows
the range that stands for) with the adapter chip and its picker (ranked
adapters, gateway-less virtual switches under "Other"), Scan / Stop, the
search box (IP prefix, names, a MAC with any separators, vendor, service,
page title), the color mode (Type | State), Export (CSV or JSON of the
table as shown, through the `rfd` save dialog on a thread; the default name
is `export::file_name`), and the settings popup: language, theme, the ring layout (Compact | Uniform), the port
list (validated, Reset), probe ports automatically, resolve names, PTR to
DNS outside the LAN, ICMP and TCP timeouts (200–2000 ms, TCP also Auto),
the discovery time, gentle mode, show offline known devices, mark new
devices, scan on start (never for a range that is not private, never in
`--demo` or scripts), the exclude list (IPs, ranges, CIDRs, MACs; a list
that does not parse stops the scan with a toast instead of scanning without
it), Support and About (version, OUI data date, the IEEE attribution,
licenses).

Left panel (232 pt, resizable, can be hidden): the network card (adapter
and medium, IPv4/prefix, own MAC, gateway with vendor and MAC, DNS, a scope
pill Private / CGNAT / ⚠ Public), the state chips All / Online / New /
Offline (with counts; "Mark all known" under them while there are new
devices), the legend of the current color mode (the kinds present, with
counts), the known networks (a click puts the subnet into the range field)
and a small "♥ Support" link at the bottom. The card's labels take the
width of the longest one in the current language, so the values keep what
a narrow panel has (a value that still does not fit is shortened and shows
in full on hover). Everything above the Support link scrolls; when it is
taller than the panel its cut edge fades out.

Host table (600 pt by default, resizable, can be hidden): virtualized
(`show_rows`, 26 pt rows), sorted by any column (IP as `u32`, missing
values last either way), columns State (dot + kind glyph + "new" pill) ·
IP · Name · Custom name · MAC · Vendor · Latency · Services (chips) · First
seen (hidden by default) · Last seen, shown or hidden through the header's
context menu (persisted). On a narrow panel the less important columns step
aside for that frame. The SPEC's 420 pt minimum width is 360 pt here: at
the 820 pt minimum window 420 left the ring ~100 pt.

Status bar (30 pt): the phase ("Discovering… 1.2 s", "Probing ports
412/800", "Done in 6.4 s") with a progress bar, "Showing 3 of 39" while a
search or a chip filters the rows, "37 online · 3 new · 214 no response"
(shortened before it would run under the buttons, in full on hover), the
notes of the scan (a warning button with a popup) and the panel toggles.

## Scans and the known store

`app/scans.rs`. Real scans use `WinBackend` and start only from the Scan
button, F5 or "scan on start" (once, only for a private range, and never
on the very first launch: with no settings saved yet nothing is sent
until the user presses Scan, so the exclude list can be filled in
first). `--demo`
uses `SimBackend::demo_realtime(7, wide, 2.4)`: the demo's 7 s of virtual
time animate in about 3 s, with `core::synth::demo_known_store` in memory
(custom names, two offline devices, a few new ones). Scripted runs without
`--demo` have no backend at all: a script can never send a packet, unless
it was started with `--live` (below).

The safety rules are the engine's (`scan::plan`): a range that is not
private and one above 4096 addresses are confirmed in a dialog
(`StartError::NeedsConfirmation`, `TooManyHosts`) and then started with
`allow_public` / a raised `max_hosts`; loopback, multicast, reserved and
oversized ranges are refused with a toast.

Events go into `model::NetView` (`apply`): `Started` sets the network and
range (another range is a new view), `HostFound` / `HostUpdated` upsert,
`Done` is authoritative. A rescan of the same range merges by IP: rows the
scan did not see become `OfflineKnown` when the store has the device and
leave otherwise. While a scan runs, a host announced by its echo before
the neighbor table gave its MAC is matched provisionally by the stored
device last seen at that address (custom name, "new"), so the New count
no longer jumps to every host of the range until `Done` (M4; it read 22
for 4 on the demo /24). "Probe again" is a one-address job without discovery that
only touches that row (`apply_reprobe`). A completed scan is recorded
(`store::record_summary`) and saved (`KnownFile`, `%APPDATA%\LanRing\data\known.json`;
`%TEMP%\lanring-dev\known.json` in scripted runs; nothing in the demo);
renames, "Mark as known", "Don't probe" and "Forget" save at once.

## Launchers

`platform::Launch` builds every command line only from an `Ipv4Addr`, a
`u16` port or a `Mac`, and runs the system's own programs by absolute path
(`%SystemRoot%\System32\mstsc.exe /v:<ip>`, `…\OpenSSH\ssh.exe <ip>` and
`…\PING.EXE -t <ip>` in a new console), so nothing next to the exe or on
`PATH` can stand in for them. Web pages (`platform::lan_url`:
`http://ip/`, `https://ip:8443/`) and `\\ip` go through
`lanring_win::shell::open_target`, which validates the target again.
Wake-on-LAN sends `core::proto::wol` packets to the network's directed
broadcast (`lanring_win::wol`). Everything runs on the shell thread.
A host on the exclude list gets nothing from the menu either: "Probe
again", Wake-on-LAN and every launcher are refused with a toast
("This host is on the exclude list: nothing is sent to it"; while the
list does not parse, for every host), and each scan also gives its list
to `WinBackend::set_exclude`, the backend's rail below the pipeline's
guard (as `lanring-cli --exclude`).
**Scripted and demo runs never launch anything**: the app records what
would run (`last_launch` in the harness log, a toast: "Demo: this would
run …" or "Script: this would run …").

## The ring contract

`ring/mod.rs` draws the ring; the app talks to it only through

```rust
pub fn show(ui: &mut Ui, state: &mut RingState, inp: RingInput<'_>) -> RingOutput
```

* `RingState` (one per view, kept by the app): caches, animation state and
  the zoom (`zoom()`, `set_zoom(Option<u32>)`: the /24 block shown of a
  range larger than `MAX_SLOTS` = 1024 addresses). The app calls `reset()`
  when a scan of another range starts. `probes()` gives the last frame's
  probe points.
* `RingInput`: `view: &NetView` (rows ascending by IP; `view.serial()`
  changes whenever something drawn changes, so caches key on it; `row(ip)`
  is a hash lookup), `pal`, `tr`, `color_mode`, `selected`,
  `layout` (`RingLayout::Compact | Uniform`, the setting),
  `hovered_from_table`, `visible: Option<&[bool]>` (which rows pass the
  filter, aligned with `view.rows()`; `None` = no filter), `time` (the
  app's clock, the one `Row::found_at` uses), `elapsed` (seconds since the
  running scan started), `now_unix` and `local_time` (dates and "ago" in
  the tooltip), `animate` (animations on), `popup_was_open` (a click that
  closes a menu must not also select).
* `RingOutput`: `hovered` (the table highlights it), `clicked:
  Option<RingHit>` (`Center`, `Host(ip)`, `Empty(ip)`, `Block(n)`, `None`;
  the app selects / clears the selection), `double_clicked` (the default
  action), `context` (a secondary click on a host: the app fixes the menu
  target and opens the shared host menu on `response`), `zoom:
  Option<Option<u32>>` (a zoom request: the block under a click in the
  overview, "out" on a click on the center),
  `response`, `probes: Option<Probes>` (`Probes::point(name)` for
  `center`, `host:<ip>`, `slot:<n>`, `block:<n>`), `rect`.
* The ring never changes app state itself and never starts anything.

`Geometry` holds the frame's center, radius R, the slots shown (first
address, count), the whole range and the block's angle map
(`ring/layout.rs`); `polar`, `point`, `slot_at`, `slot_of`, `slot_point`,
`run_of` and `hit` make hit testing cheap: pointer → (r, angle) → slot
(one division in the uniform layout and the overview, a binary search
over the precomputed slot edges in the compact one) → address →
`view.row(ip)`. Angles run clockwise from 12 o'clock in address order
(.255 and .0 meet at the top).

**Ring layout** (Settings › Ring layout, `set layout compact|uniform`;
`settings.rs` version 2, older files get Compact). *Uniform* is SPEC.md
§4.2 as written: every address 1.4° of a /24, so slot i sits at the
address ending in i. *Compact* (the default) keeps the order but gives
the angle to what is there: every slot that draws a cell (alive,
unconfirmed, a shown offline known device) gets the same angle (at most
10°), and a run of L empty addresses shrinks to `min(L, 1 + 0.2·L)`
uniform slots, so a lone missing address stays a one-slot gap and a
40-address stretch stays clearly wider than a 4-address one. On the demo
/24 a host gets ~6.2° instead of 1.4° and every host gets its name
(a few shortened where the panel edge is near). The quarter
labels sit where .0/.64/.128/.192 fall on the map (one that would touch
another is left out); the latency and service cells use the host's span.
A run of empty addresses is one hover target: the whole gap lights up
and the tooltip says "192.168.77.64 – .73 · no response · 10 addresses"
(plus the known devices a filter hides in it). The target map is cached
by (view serial, filter, block, layout); a change (the setting, hosts
found during a scan, a filter hiding an offline device) moves the slot
edges over 0.32 s with the zoom's ease, and a change that comes while
one runs waits for it (a scan moves the ring in smooth steps instead of
stalling the ease every frame). A zoom opens the block's map from
uniform (on the overview's slivers) to its layout. The overview of a
larger range stays uniform.

**The ring** (SPEC.md §4.2–4.4; modules `geometry`, `scene`, `overview`,
`mesh`, `labels`, `paint`, `tooltip`):

* One block (a /24 or smaller, or the /24 a larger range is zoomed into),
  from the center out: the disc (range, the big online count, "4 new · 2
  offline"; while scanning "Scanning… 62%", the elapsed time and a
  progress ring along its edge; "⌃ Overview" when zoomed, only the arrow
  on a small disc), the quarter
  labels, the latency band (OKLCH ramp green → red, gray = ARP only), the
  main band (kind or state colors; unconfirmed striped, offline known
  devices outlined, empty addresses a faint track; in the uniform layout
  a lone host reaches 30 % into free neighbouring slots so it reads as a
  bar), four service
  sub-rings (Web, Remote, Files, Other; a lit cell is a softer echo of the
  host's color), the "new" dots, and radial names (upright on the left
  half, greedy by priority, never overlapping, ".23" when a name does not
  fit, none below R = 200).
* The overview of a larger range: an inner ring of /24 blocks shaded by
  their online count and labeled where the label fits (narrow empty blocks
  of a /16 merge into one smooth arc), an outer ring of host slivers
  (≥ 1.2 pt). A click on a block zooms in (the table scrolls the block's
  first host to its top; 0.22 s, the piecewise-affine
  angle map of RingScan, the hosts sliding from their slivers into the
  main band, labels fading in after it); a click on the center zooms out;
  the toolbar shows the breadcrumb.
* The static part is one mesh (4× MSAA, no feathering), cached by (view
  serial, geometry, theme, color mode, filter); per frame come the radar
  sweep while scanning (0.8 rev/s, fading over 0.3 s after it), the
  0.35 s ping-in pulse of a host just found, the hover / selection
  highlights, the labels and the center disc. The ring asks for repaints
  only while something moves; animations follow Windows' "Animation
  effects" setting.
* Hover shows the tooltip of SPEC.md §4.3 (an empty slot: "no response",
  or the known device last seen there; a compact run: its first and last
  address and how many); click selects (the table follows),
  double click runs the default action, right click opens the shared host
  menu.

Measured on the demo (release build, 1360×840, Windows): a frame of the
/24 ring costs ~0.37 ms CPU at p50 (p95 ~1 ms, mesh rebuilds included);
the 192.168.0.0/16 overview ~0.35 ms p50 / 0.48 ms p95 while the pointer
moves over it, and the frame interval stays at the 16.7 ms of vsync. The
unit test `a_16_overview_builds_fast` builds a /16 with 4000 hosts in
~0.5 ms (17.7k vertices) and a zoom frame in ~0.55 ms.

## Test harness

`--script "cmd; cmd; ..."` (or `--script-file`) drives the real app through
egui's input pipeline, as in RingScan: OS input is dropped, scripted
pointer and keyboard events are injected in `raw_input_hook`, screenshots go
through `Context::request_screenshot` and are saved as PNG. Coordinates are
egui points. Scripted runs are sandboxed: settings in
`%TEMP%\lanring-dev\script-state.ron` (wiped at start unless
`LANRING_KEEP_STATE` is set), copies go to the log instead of the
clipboard, links and launchers are only recorded, and **without `--demo`
there is no backend, so `scan` is refused** (unless `--live`, below). Use `--demo` for every scripted
run, except a deliberate check on a real network:

**`--live`** (development only) gives a script the real `WinBackend`.
Every way it can start a scan (`scan`, F5, the Scan button, a re-probe)
is refused until the script has set a non-empty exclude list (`set
exclude <ip,…>`), and launchers and links are still only recorded. Its
known store is `%TEMP%\lanring-dev\known.json` (delete it for a first
"baseline" scan). Screenshots and logs of a live run show the real
network: they belong in the git-ignored `shots/` only, never in the
repo.

| Command | Effect |
|---|---|
| `wait <sec>` / `wait-scan [timeout]` | let frames run / until no scan runs |
| `size <w> <h>` | resize the window |
| `move`, `click`, `dblclick` with `x y` or `@probe` (`click` takes `left`, `right` or `middle` before or after the target); `scroll dy` | pointer |
| `key <Name> [ctrl] [shift] [alt]`, `type <text>` | keyboard |
| `shot <file.png>` | screenshot (the script waits until it is written) |
| `lang uk\|en\|auto`, `theme light\|dark\|system`, `colors type\|state` | settings |
| `scan [range]` / `stop` | the Scan / Stop buttons (`--demo`, or `--live` after `set exclude`) |
| `select <ip>\|none`, `filter <text>`, `chip all\|online\|new\|offline` | selection, search box, state chips |
| `zoom <block>\|out` | zoom the ring into a /24 block of a larger range |
| `export <file.csv\|.json>` | export without the dialog (a bare name goes to `%TEMP%\lanring-dev`) |
| `panel left\|table on\|off` | panels |
| `set ports\|icmp\|tcp\|sweep\|offline\|new\|names\|gentle\|probe-ports\|exclude\|layout\|column\|sort …` | more settings (`layout compact\|uniform`) |
| `log <file.json>` | state dump (below) |
| `synth <range> <hosts>` | a synthetic view: `hosts` alive hosts spread over `range` (`--demo` only; frame times of a /16 overview without traffic) |
| `idle <sec>` | the harness stops driving frames for `sec` s (0–600); the log's `idle` has the frames drawn meanwhile (0–1 = no repaint loop), the process CPU time and egui's repaint causes |
| `quit` | close (scripts also stop after 600 s) |

Probes: `@host:<ip>`, `@slot:<n>`, `@block:<n>`, `@center` (the ring),
`@row:<ip>` (a visible table row) and `@btn:<name>`:

* toolbar: `panel-left`, `range`, `adapter` (its menu: `adapter-auto`,
  `adapter-<i>`), `scan`, `stop`, `crumb-out`, `search`, `search-clear`,
  `colors-0` / `colors-1` (Type / State), `export` (`export-csv`,
  `export-json`), `settings`, `panel-right`;
* the settings popup: `lang-auto|uk|en`, `theme-system|light|dark`,
  `layout-compact|uniform`,
  `set-probe-ports`, `ports-reset`, `set-names`, `set-public-dns`,
  `set-gentle`, `tcp-auto`, `set-offline`, `set-new`, `set-scan-on-start`,
  `settings-support`, `about`;
* left panel: `chip-all`, `chip-online`, `chip-new`, `chip-offline`,
  `mark-all-known`, `known-<i>`, `support`; status bar: `notes`,
  `toggle-left`, `toggle-table`; table header: `col-<column key>`;
* the host menu (ring or table, while open): `menu-web` (its submenu
  `menu-web-<port>`), `menu-rdp`, `menu-ssh`, `menu-shares`, `menu-ping`,
  `menu-wake`, `menu-rename`, `menu-copy` (`menu-copy-ip|mac|name|row`),
  `menu-reprobe`, `menu-no-probe`, `menu-mark-known`, `menu-forget`;
* dialogs: `ok` / `cancel` of a confirmation, `about-close`, and in the
  Support dialog `jar`, `copy-usdt`, `copy-btc`, `donate-page`, `close`.

Menus and popups record theirs through `harness::probe` (anywhere in the
UI, a no-op outside scripts), so a probe exists only while its menu is
open. A probe resolves against the last frame's layout, so a pointer
command that follows an app command (`filter`, `chip`, `select`, ...)
waits one frame for the new layout on its own; a `size` still needs a
`wait`.

The log has `live`, the scan (job, running, range, link, addresses, phase,
progress, how it finished, notes, the view's serial, the known network),
the network card, the automatic range, the adapters, the counts (rows,
visible, online, new, unconfirmed, offline, no response), the table order,
the selected and hovered host, the filter and chip, the zoom, the inline
edit, the known store (networks; for the view's network its devices and
the new, renamed and "Don't probe" ones, and its scans), the settings,
the probes, frame times, the `idle` window, window, ring rect, font,
toasts, the "clipboard", the last launch, the last export, whether the
Support / About / settings popups are open, the confirmation and the
harness errors.

From WSL (see `scripts/winrun.sh`):

```bash
LANRING_WIN_FIXED=1 cargo run --release --target x86_64-pc-windows-gnu -p lanring -- \
  --demo --script-file 'C:\Users\<you>\AppData\Local\Temp\lanring-dev\shots\m3.txt'
```

### Taking screenshots

1. Find the Windows temp folder (`cmd.exe /c echo %TEMP%`) and create
   `%TEMP%\lanring-dev\shots` (from WSL: `/mnt/c/Users/<you>/AppData/Local/Temp/lanring-dev/shots`).
2. Write a script there. Every path in it (`shot`, `log`, `export`) must
   be an **absolute Windows path**: a relative one lands next to the exe
   in `%TEMP%\lanring-dev\fixed`, and a path whose backslashes a shell
   ate (`C:Users...`) becomes a folder there. End the script with `quit`.
3. Run it with `--demo` (or `--demo=wide` for the overview) as above. The
   window shows on the desktop for a few seconds; the harness feeds only
   its own window and never captures the desktop (`shot` is egui's
   `request_screenshot` of the app's own frame).
4. Copy the PNGs to the repo's git-ignored `shots/` and look at them;
   check the `log` dump for `errors` and `toasts`.

A typical script (the M3 gate set is `shots/m3/`, made by two such
scripts: the /24 demo and `--demo=wide`):

```text
size 1360 840
theme light
lang en
scan
wait 1.1
shot C:\Users\<you>\AppData\Local\Temp\lanring-dev\shots\m3\03-scanning-radar.png
wait-scan 30
move 700 830
wait 1
shot C:\Users\<you>\AppData\Local\Temp\lanring-dev\shots\m3\01-main-en-light.png
move @host:192.168.77.14
wait 0.8
shot C:\Users\<you>\AppData\Local\Temp\lanring-dev\shots\m3\04-tooltip.png
click right @host:192.168.77.1
move @btn:menu-web
wait 0.6
shot C:\Users\<you>\AppData\Local\Temp\lanring-dev\shots\m3\05-context-menu.png
key Escape
key Escape
log C:\Users\<you>\AppData\Local\Temp\lanring-dev\shots\m3\a.json
quit
```

`move 700 830` parks the pointer on the status bar so no tooltip or hover
highlight is in the picture. `wait 1.1` after `scan` catches the radar
mid-sweep of the /24 demo (which ends after about 3 s); use `wait-scan`
before anything that needs the finished scan.

## Architecture

| Module | Role |
|---|---|
| `main.rs` | arguments, `--cli` routing, window and GPU options, panic note, fatal-error message box |
| `console.rs` | console attach for `--cli` / `--help` |
| `app/` | state and frame loop (`mod.rs`), scans and the known store (`scans.rs`), actions (`apply.rs`), the ring area (`ring_view.rs`), harness glue and the state dump (`scripting.rs`), headless whole-frame tests (`tests.rs`) |
| `model.rs` | `NetView`: rows from scan events + the known store, filter (`Query`, `StateFilter`) and sort |
| `ring/` | the ring map behind the contract above |
| `hosts_table.rs` | the virtualized table |
| `panels.rs` | toolbar, settings popup, left panel, status bar, About |
| `actions.rs` | `Action`, the host menu |
| `platform.rs` | launchers, links, the shell thread, local time, the save dialog |
| `dialogs.rs`, `widgets.rs`, `support.rs` | confirmations and toasts, WinUI-style widgets, the Support dialog |
| `theme.rs`, `colors.rs`, `i18n.rs`, `settings.rs` | fonts, glyphs and styles; kind / state / latency colors (OKLCH); all strings (uk + en); persisted settings |
| `jobs.rs` | background queries (the adapter list and the automatic plan) |
| `harness.rs` | `--script` parsing and input injection |
| `icon_art.rs` | the logo, shared by `build.rs` and the window icon |

## Tests

`cargo test -p lanring` (Linux): settings migrate / sanitize, i18n plurals
and that every note, error, kind and phase is translated, colors readable
in both themes, the table layout, model merge from real simulator events
(authoritative `Done`, known store names / new / offline, rescan merge,
filter and sort), ring geometry and hit tests, the compact angle map (monotonic, covers the circle, hit test round trip, host angle, runs; the layout switch and a zoom animate with every step monotonic and then rest), harness parsing and the
probe resolver, launcher command lines, the Support dialog's addresses and
QR codes, and headless whole-frame tests of the real `App` on the demo
network (scan, keyboard, rename, dialogs standing in front of shortcuts,
the Support dialog and every control fitting the 820×560 window, launchers
only recorded, known-store edits, filter, chips, columns, export, no scan
in a script without `--demo`, no repaint at rest after a scan, menu and
settings probes, a pointer sweep over every window size in both themes and
languages; M4: F5 rescan merge with a device leaving and one joining,
"Mark as known", "Mark all known", rename, "Don't probe" and "Forget"
read back from a real known.json, port / name / gentle / exclude
settings taking effect on the next scan (from the simulator's command
log), Wake-on-LAN to the directed broadcast, an excluded host refused
re-probe, Wake-on-LAN and launchers, the public / large range
confirmations and the refusals, Esc stopping a running scan, the adapter
picker with three adapters, `--live` refusing every scan path without an
exclude list), the New count during a scan never above the final one,
synthetic views, the harness's `synth` and `idle`, and the ring on odd
data (no range, /32, /31, /30, an empty
/16, very long, right-to-left and control-character names, windows down
to 1×1, zoom into blocks that do not exist).

The same 89 tests pass on the Windows host
(`LANRING_WIN_FIXED=1 cargo test --target x86_64-pc-windows-gnu -p lanring`).

M3 gate (2026-11-30): `cargo fmt --check`, clippy `-D warnings` on Linux
and the Windows target, `cargo test --workspace` (Linux), the Windows host
tests of `lanring-win`, `lanring-engine` and `lanring` with
`LANRING_NET_TESTS=1`, `check-net-rules.sh`, release `lanring.exe` and
`lanring-cli.exe` through `check-exe-imports.sh`; firewall rules with
`lanring` in the program path 0 before and after. The scripted demo runs
draw a frame in ~0.4 ms CPU at p50 (p95 0.7 ms for the /24, 1.2 ms for
the /22 with its zoom) at the 16.7 ms vsync interval.

M4 gate (2026-11-30): the same checks; the Windows host tests of the
whole workspace with `LANRING_NET_TESTS=1` (now really forwarded by
`scripts/winrun.sh`; the LAN-only ones print `SKIP`), firewall rules with
`lanring` in the program path 0 before and 0 after them and all the GUI
runs below. The final demo set (`shots/m4/final-*`, two scripts like the
one above on the release exe, 1360×840): main EN light, main UK dark, the
radar mid-scan, a tooltip, the host menu with its web submenu, the
settings popup (UK dark), the `--demo=wide` overview and a zoomed block,
and the Uniform layout for comparison; no harness errors or toasts, a
frame 0.40 ms CPU at p50 (p95 0.89 ms) for the /24 and 0.37 ms (p95
1.08 ms) for the /22, at the 16.7 ms vsync interval.

M5 gate (2026-12-01): the same checks, plus clippy with
`clippy::undocumented_unsafe_blocks` denied on the Windows target; 309
Linux tests and 339 Windows host tests with `LANRING_NET_TESTS=1` (only
the `lan` / `lan11` ones print `SKIP`); firewall rules with `lanring` in
the program path 0 before and 0 after. Two fixes on the way: the
`a1_neighbors` comparison raced an entry that resolved between its two
snapshots (all-zero MAC from `Get-NetNeighbor`, a real one from ours), and
`scripts/winrun.sh` now retries its `%TEMP%` lookup instead of exiting
silently. Still open: under `cargo test` a host test exe now and then
exits 1 with no output (4 of 19 in one run, none in three later runs);
a rerun passes.

## Real network (M4)

Scripted runs of the release `lanring.exe --live` on the author's PC
(Windows 11, wired, a home /24), the hosts the author asked not to
probe excluded through `set exclude`, ports and titles off, names on; screenshots and logs only in
the git-ignored `shots/m4/real-*`. Aggregates:

| run | result |
|---|---|
| baseline (empty known store) | 13 online + 1 unconfirmed (the excluded host, listed passively from the neighbor cache; it got nothing), done in 5.9 s; all 13 recorded, none new |
| rescan, new process (merge with known.json) | the same 14 rows, 0 new, 0 offline; done in 5.7–6.7 s (2.2 s when no ICMP-dropping device held the confirm window) |
| Forget → F5 → Mark as known | the forgotten device came back new (New chip 1, the "new" pill and dot), "Mark as known" from the host menu took it to 0 in the view and in known.json |
| rename (F2, Enter) | in known.json at once, shown by the next process |
| Wake-on-LAN | only recorded ("Script: this would run wake … via <prefix>.255:9") |
| frames | 0.23–0.44 ms CPU at p50, 0.38–0.6 ms at p95, at the 16.7 ms vsync interval |
| at rest after a scan (`idle 10`) | 1 frame (the harness's own wake-up), 0 ms process CPU (it was 47 ms per 6 s before the UDP and DNS worker threads stopped polling, see `crates/win/README.md`) |

Found and fixed on the real network: a Mac that advertises AirPlay was
classified "TV & media" (the name hint now wins over `_airplay` /
`_raop`), the launcher toast said "Demo" in a script, and the backend's
idle polling above.

The /16 overview without traffic (`--demo` + `synth 10.0.0.0/16 4000`,
a pointer sweep of 11 s over the ring): 0.58 ms CPU per frame at p50,
0.77 ms at p95, max 1.6 ms, at the 16.7 ms vsync interval; at rest 1
frame in 4 s. The demo /24 and the /22 (`shots/m4/demo-*`): 0.37–0.41 ms
at p50, 0.7–1.2 ms at p95.

## Defender scan (M5)

SPEC.md §7 item 14: a local Microsoft Defender custom scan of the
release builds (`cargo build --release --target x86_64-pc-windows-gnu`,
the same profile CI uses) on the author's PC, run as
`MpCmdRun.exe -Scan -ScanType 3 -File <exe> -DisableRemediation` from a
copy in `%TEMP%`. Local scan only: no sample submission, no upload.

| exe | size | result |
|---|---|---|
| `lanring.exe` | 15.6 MiB | no threats found, exit 0 |
| `lanring-cli.exe` | 2.4 MiB | no threats found, exit 0 |

Defender platform 4.18.26100.4, signatures 1.463.551.0 (updated the
same day), real-time protection on; `Get-MpThreatDetection` listed
nothing for either file. Scanned twice (before and after the last code
change of M5, so the second pair matches the tree), the same result.
This says nothing about SmartScreen reputation or other vendors' engines;
the README's Download section covers those.
